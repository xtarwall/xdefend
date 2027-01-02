package com.xtarwall.xdefend;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** neverHold: addresses and ranges that are never given the 429 hold. Parsed once at start; a wrong entry throws. */
final class NeverHold {
    static final int MAX = 256;
    private static final Pattern IP_RE = Pattern.compile("^[0-9a-fA-F:.]{2,45}$");
    private static final Pattern V4_RE = Pattern.compile("^[0-9]{1,3}(?:\\.[0-9]{1,3}){3}$");
    private static final Pattern MAPPED_RE = Pattern.compile("^::ffff:([0-9]{1,3}(?:\\.[0-9]{1,3}){3})$");
    private static final Pattern PREF_RE = Pattern.compile("^(?:0|[1-9]\\d{0,2})$");

    static final class Range {
        final int fam;
        final long net4, mask4;
        final byte[] net6, mask6;
        Range(int fam, long net4, long mask4, byte[] net6, byte[] mask6) {
            this.fam = fam; this.net4 = net4; this.mask4 = mask4; this.net6 = net6; this.mask6 = mask6;
        }
    }

    private static void fail(String msg) {
        throw new IllegalArgumentException("live guard: " + msg);
    }

    private static String q(Object raw) {
        if (raw == null) return "null";
        if (!(raw instanceof String)) return String.valueOf(raw);
        return "\"" + ((String) raw).replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    /** dotted IPv4 as a 32-bit number, or -1. Octets are 0-255; compared as a number, never as text. */
    private static long v4(String s) {
        if (s == null || !V4_RE.matcher(s).matches()) return -1;
        String[] o = s.split("\\.");
        long n = 0;
        for (String p : o) {
            int v = Integer.parseInt(p);
            if (v > 255 || (p.length() > 1 && p.charAt(0) == '0')) return -1;
            n = (n << 8) | v;
        }
        return n;
    }

    private static boolean tailOk(String s) {
        int i = s.lastIndexOf(':');
        if (i < 0) return true;
        String tail = s.substring(i + 1);
        return tail.indexOf('.') < 0 || v4(tail) >= 0;
    }

    private static byte[] v6(int[] groups) {
        byte[] n = new byte[16];
        for (int i = 0; i < 8; i++) {
            n[i * 2] = (byte) (groups[i] >> 8);
            n[i * 2 + 1] = (byte) groups[i];
        }
        return n;
    }

    private static long mappedV4(int[] groups) {
        if (groups == null || groups.length != 8) return -1;
        for (int i = 0; i < 5; i++) if (groups[i] != 0) return -1;
        if (groups[5] != 0xffff) return -1;
        return ((long) groups[6] << 16) | groups[7];
    }

    /** the request address as a number: IPv4, IPv4-mapped IPv6 as that IPv4, else IPv6. Same address the hold uses. */
    private static Object[] addr(String ip) {
        if (ip == null || !IP_RE.matcher(ip).matches()) return null;
        String s = Js.asciiLower(ip);
        if (s.indexOf(':') < 0) {
            long n = v4(s);
            return n < 0 ? null : new Object[] {4, n, null, false};
        }
        if (!tailOk(s)) return null;
        java.util.regex.Matcher m = MAPPED_RE.matcher(s);
        if (m.matches()) {
            long n = v4(m.group(1));
            return n < 0 ? null : new Object[] {4, n, null, true};
        }
        int[] g = Hosts.parseV6(s);
        if (g == null) return null;
        long v4 = mappedV4(g);
        if (v4 >= 0) return new Object[] {4, v4, null, true};
        return new Object[] {6, 0L, v6(g), false};
    }

    private static long mask4(int prefix) {
        return prefix == 0 ? 0 : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
    }

    private static byte[] mask6(int prefix) {
        byte[] m = new byte[16];
        for (int i = 0; i < 16; i++) {
            int bits = prefix - i * 8;
            m[i] = (byte) (bits >= 8 ? 0xff : bits > 0 ? (0xff << (8 - bits)) & 0xff : 0);
        }
        return m;
    }

    private static byte[] and6(byte[] a, byte[] mask) {
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) out[i] = (byte) (a[i] & mask[i]);
        return out;
    }

    private static boolean eq6(byte[] a, byte[] b) {
        for (int i = 0; i < 16; i++) if (a[i] != b[i]) return false;
        return true;
    }

    /** parse neverHold at start: at most 256 IPv4 / IPv6 addresses or CIDR ranges. A wrong entry stops the app. */
    static List<Range> parse(Object list) {
        if (list == null) return null;
        List<?> items;
        if (list instanceof List) items = (List<?>) list;
        else if (list instanceof Object[]) items = java.util.Arrays.asList((Object[]) list);
        else if (list instanceof String[]) items = java.util.Arrays.asList((String[]) list);
        else {
            fail("neverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges");
            return null;
        }
        if (items.size() > MAX) fail("neverHold takes at most " + MAX + " entries");
        List<Range> out = new ArrayList<>();
        for (Object raw : items) {
            if (!(raw instanceof String) || ((String) raw).isEmpty()) {
                fail("neverHold entry " + q(raw) + " is not an IPv4 or IPv6 address or CIDR range");
            }
            String text = (String) raw;
            int slash = text.indexOf('/');
            String addr = slash < 0 ? text : text.substring(0, slash);
            String pref = slash < 0 ? null : text.substring(slash + 1);
            if (slash >= 0 && (pref.isEmpty() || text.indexOf('/', slash + 1) >= 0 || !PREF_RE.matcher(pref).matches())) {
                fail("neverHold entry " + q(text) + " is not an IPv4 or IPv6 address or CIDR range");
            }
            Object[] a = addr(addr);
            if (a == null) fail("neverHold entry " + q(text) + " is not an IPv4 or IPv6 address or CIDR range");
            int fam = (Integer) a[0];
            boolean mapped = (Boolean) a[3];
            if (fam == 4) {
                int prefix = pref == null ? 32 : Integer.parseInt(pref);
                if (mapped && pref != null) {
                    if (prefix > 128 || prefix < 96) fail("neverHold entry " + q(text) + " is not an IPv4 or IPv6 address or CIDR range");
                    prefix -= 96;
                } else if (prefix > 32) {
                    fail("neverHold entry " + q(text) + " is not an IPv4 or IPv6 address or CIDR range");
                }
                if (prefix < 8) fail("neverHold range " + q(text) + " is wider than /8 (IPv4) or /32 (IPv6)");
                long mask = mask4(prefix);
                long n4 = (Long) a[1];
                out.add(new Range(4, n4 & mask, mask, null, null));
            } else {
                int prefix = pref == null ? 128 : Integer.parseInt(pref);
                if (prefix > 128) fail("neverHold entry " + q(text) + " is not an IPv4 or IPv6 address or CIDR range");
                if (prefix < 32) fail("neverHold range " + q(text) + " is wider than /8 (IPv4) or /32 (IPv6)");
                byte[] mask = mask6(prefix);
                byte[] n6 = (byte[]) a[2];
                out.add(new Range(6, 0, 0, and6(n6, mask), mask));
            }
        }
        return out.isEmpty() ? null : out;
    }

    static boolean contains(List<Range> ranges, String ip) {
        if (ranges == null || ranges.isEmpty()) return false;
        Object[] a = addr(ip);
        if (a == null) return false;
        int fam = (Integer) a[0];
        for (Range r : ranges) {
            if (r.fam != fam) continue;
            if (fam == 4) {
                if ((((Long) a[1]) & r.mask4) == r.net4) return true;
            } else if (eq6(and6((byte[]) a[2], r.mask6), r.net6)) {
                return true;
            }
        }
        return false;
    }
}
