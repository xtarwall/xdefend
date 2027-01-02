#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend;

/// <summary>NeverHold: addresses and ranges that are never given the 429 hold. Parsed once at start; a wrong entry throws.</summary>
internal static class NeverHold
{
    internal const int MAX = 256;
    const RegexOptions RX = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    static readonly Regex IP_RE = new Regex(@"^[0-9a-fA-F:.]{2,45}\z", RX, Regex.InfiniteMatchTimeout);
    static readonly Regex V4_RE = new Regex(@"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z", RX, Regex.InfiniteMatchTimeout);
    static readonly Regex MAPPED_RE = new Regex(@"^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z", RX, Regex.InfiniteMatchTimeout);
    static readonly Regex PREF_RE = new Regex(@"^(?:0|[1-9][0-9]{0,2})\z", RX, Regex.InfiniteMatchTimeout);

    internal sealed class Range
    {
        internal readonly int fam;
        internal readonly long net4, mask4;
        internal readonly byte[] net6, mask6;
        internal Range(int fam, long net4, long mask4, byte[] net6, byte[] mask6)
        {
            this.fam = fam; this.net4 = net4; this.mask4 = mask4; this.net6 = net6; this.mask6 = mask6;
        }
    }

    static void Fail(string msg) { throw new ArgumentException("live guard: " + msg); }

    static string Q(object raw)
    {
        if (raw == null || raw == Js.NULL) return "null";
        if (!(raw is string s)) return Convert.ToString(raw, CultureInfo.InvariantCulture);
        return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
    }

    /// <summary>dotted IPv4 as a 32-bit number, or -1. Octets are 0-255; compared as a number, never as text.</summary>
    static long V4(string s)
    {
        if (s == null || !V4_RE.IsMatch(s)) return -1;
        string[] o = s.Split('.');
        long n = 0;
        for (int i = 0; i < o.Length; i++)
        {
            int v = int.Parse(o[i], CultureInfo.InvariantCulture);
            if (v > 255 || (o[i].Length > 1 && o[i][0] == '0')) return -1;
            n = (n << 8) | (uint)v;
        }
        return n;
    }

    static bool TailOk(string s)
    {
        int i = s.LastIndexOf(':');
        if (i < 0) return true;
        string tail = s.Substring(i + 1);
        return tail.IndexOf('.') < 0 || V4(tail) >= 0;
    }

    static byte[] V6(int[] groups)
    {
        byte[] n = new byte[16];
        for (int i = 0; i < 8; i++)
        {
            n[i * 2] = (byte)(groups[i] >> 8);
            n[i * 2 + 1] = (byte)groups[i];
        }
        return n;
    }

    static long MappedV4(int[] groups)
    {
        if (groups == null || groups.Length != 8) return -1;
        for (int i = 0; i < 5; i++) if (groups[i] != 0) return -1;
        if (groups[5] != 0xffff) return -1;
        return ((long)groups[6] << 16) | (uint)groups[7];
    }

    /// <summary>the request address as a number: IPv4, IPv4-mapped IPv6 as that IPv4, else IPv6. Same address the hold uses.</summary>
    static object[] Addr(string ip)
    {
        if (ip == null || !IP_RE.IsMatch(ip)) return null;
        string s = Js.asciiLower(ip);
        if (s.IndexOf(':') < 0)
        {
            long n = V4(s);
            return n < 0 ? null : new object[] { 4, n, null, false };
        }
        if (!TailOk(s)) return null;
        Match m = MAPPED_RE.Match(s);
        if (m.Success)
        {
            long n = V4(m.Groups[1].Value);
            return n < 0 ? null : new object[] { 4, n, null, true };
        }
        int[] g = Hosts.parseV6(s);
        if (g == null) return null;
        long v4 = MappedV4(g);
        if (v4 >= 0) return new object[] { 4, v4, null, true };
        return new object[] { 6, 0L, V6(g), false };
    }

    static long Mask4(int prefix)
    {
        return prefix == 0 ? 0 : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
    }

    static byte[] Mask6(int prefix)
    {
        byte[] m = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            int bits = prefix - i * 8;
            m[i] = (byte)(bits >= 8 ? 0xff : bits > 0 ? (0xff << (8 - bits)) & 0xff : 0);
        }
        return m;
    }

    static byte[] And6(byte[] a, byte[] mask)
    {
        byte[] out_ = new byte[16];
        for (int i = 0; i < 16; i++) out_[i] = (byte)(a[i] & mask[i]);
        return out_;
    }

    static bool Eq6(byte[] a, byte[] b)
    {
        for (int i = 0; i < 16; i++) if (a[i] != b[i]) return false;
        return true;
    }

    static IList Items(object list)
    {
        if (list is string) { Fail("NeverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges"); return null; }
        if (list is Array arr)
        {
            if (arr.Rank != 1) Fail("NeverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges");
            Type et = arr.GetType().GetElementType();
            if (et != typeof(string) && et != typeof(object)) Fail("NeverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges");
            if (arr.Length > MAX) Fail("NeverHold takes at most " + MAX + " entries");
            return arr;
        }
        if (list is IList il && !(list is IDictionary))
        {
            Type t = list.GetType();
            if (t.IsGenericType && t.GetGenericTypeDefinition() == typeof(List<>))
            {
                Type et = t.GetGenericArguments()[0];
                if (et != typeof(string) && et != typeof(object)) Fail("NeverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges");
            }
            if (il.Count > MAX) Fail("NeverHold takes at most " + MAX + " entries");
            return il;
        }
        Fail("NeverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges");
        return null;
    }

    /// <summary>parse NeverHold at start: at most 256 IPv4 / IPv6 addresses or CIDR ranges. A wrong entry stops the app.</summary>
    internal static List<Range> Parse(object list)
    {
        if (list == null) return null;
        IList items = Items(list);
        if (items.Count > MAX) Fail("NeverHold takes at most " + MAX + " entries");
        var out_ = new List<Range>();
        foreach (object raw in items)
        {
            string text = raw as string;
            if (text == null || text.Length == 0)
            {
                Fail("NeverHold entry " + Q(raw) + " is not an IPv4 or IPv6 address or CIDR range");
                return null;
            }
            int slash = text.IndexOf('/');
            string addr = slash < 0 ? text : text.Substring(0, slash);
            string pref = slash < 0 ? null : text.Substring(slash + 1);
            if (slash >= 0 && (pref.Length == 0 || text.IndexOf('/', slash + 1) >= 0 || !PREF_RE.IsMatch(pref)))
                Fail("NeverHold entry " + Q(text) + " is not an IPv4 or IPv6 address or CIDR range");
            object[] a = Addr(addr);
            if (a == null) Fail("NeverHold entry " + Q(text) + " is not an IPv4 or IPv6 address or CIDR range");
            int fam = (int)a[0];
            bool mapped = (bool)a[3];
            if (fam == 4)
            {
                int prefix = pref == null ? 32 : int.Parse(pref, CultureInfo.InvariantCulture);
                if (mapped && pref != null)
                {
                    if (prefix > 128 || prefix < 96) Fail("NeverHold entry " + Q(text) + " is not an IPv4 or IPv6 address or CIDR range");
                    prefix -= 96;
                }
                else if (prefix > 32)
                    Fail("NeverHold entry " + Q(text) + " is not an IPv4 or IPv6 address or CIDR range");
                if (prefix < 8) Fail("NeverHold range " + Q(text) + " is wider than /8 (IPv4) or /32 (IPv6)");
                long mask = Mask4(prefix);
                long n4 = (long)a[1];
                out_.Add(new Range(4, n4 & mask, mask, null, null));
            }
            else
            {
                int prefix = pref == null ? 128 : int.Parse(pref, CultureInfo.InvariantCulture);
                if (prefix > 128) Fail("NeverHold entry " + Q(text) + " is not an IPv4 or IPv6 address or CIDR range");
                if (prefix < 32) Fail("NeverHold range " + Q(text) + " is wider than /8 (IPv4) or /32 (IPv6)");
                byte[] mask = Mask6(prefix);
                byte[] n6 = (byte[])a[2];
                out_.Add(new Range(6, 0, 0, And6(n6, mask), mask));
            }
        }
        return out_.Count == 0 ? null : out_;
    }

    internal static bool Contains(List<Range> ranges, string ip)
    {
        if (ranges == null || ranges.Count == 0) return false;
        object[] a = Addr(ip);
        if (a == null) return false;
        int fam = (int)a[0];
        for (int i = 0; i < ranges.Count; i++)
        {
            Range r = ranges[i];
            if (r.fam != fam) continue;
            if (fam == 4)
            {
                if ((((long)a[1]) & r.mask4) == r.net4) return true;
            }
            else if (Eq6(And6((byte[])a[2], r.mask6), r.net6)) return true;
        }
        return false;
    }
}
