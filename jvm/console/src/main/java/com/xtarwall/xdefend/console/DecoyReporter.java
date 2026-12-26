package com.xtarwall.xdefend.console;

import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.ReportInfo;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;

/**
 * Reports decoy touches to the console (console.js createDecoyReporter, python xdefend_console.DecoyReporter): each touch
 * becomes a signed report (decoy id, a trip id, time, IP / ASN / country / user agent / method / path without query;
 * never a body) POSTed to the {@code reportUrl} the console gave you, signed with the raw trip key
 * ({@code x-xtarwall-signature: t=..,v1=..}). A 429 / 5xx / unreachable answer is retried at most 4 times within 20 s
 * (backoff 1..8 s, Retry-After honoured, 0-250 ms jitter), re-signed each attempt with the same trip id, at most 100
 * waiting to retry and at most 256 outstanding (queued, in flight or retrying; past that a touch is dropped and onError
 * told). Never in the request path; no proxy, no redirect (the default transport).
 *
 * <p>The JVM decoy guard answers a touch locally and emits a {@code decoy_hit} event; hand that event over:
 * <pre>{@code
 * DecoyReporter decoys = new DecoyReporter(new DecoyReporter.Settings().reportUrl(url).orgId(org).tripKey(key));
 * new Options().decoys(...).onEvent(e -> { if (e.type().equals("decoy_hit")) decoys.trip(e); });
 * }</pre>
 */
public final class DecoyReporter {
    /** "t=<unix seconds>,v1=<hex HMAC-SHA256(trip key, '<t>.<body>')>" on decoy reports */
    public static final String SIGNATURE_HEADER = "x-xtarwall-signature";
    static final int RETRY_BUDGET_MS = 20000, RETRY_MAX_WAIT_MS = 8000, MAX_WAITING = 100, MAX_OUTSTANDING = 256;

    /** Settings for {@link DecoyReporter#DecoyReporter(Settings)}: reportUrl, orgId and tripKey are required. */
    public static final class Settings {
        String reportUrl, orgId, tripKey;
        Double timeoutMs;
        int maxRetries = 4;
        DoubleSupplier now;
        Consumer<Throwable> onError;
        Transport transport;

        /** the report URL from the console (https; plain http only to localhost, 127.0.0.1 or [::1]) */
        public Settings reportUrl(String v) { reportUrl = v; return this; }
        /** your org's UUID */
        public Settings orgId(String v) { orgId = v; return this; }
        /** base64url, at least 32 bytes (from the mint response); keep it on your server */
        public Settings tripKey(String v) { tripKey = v; return this; }
        /** per attempt (default 5000, 100..30000) */
        public Settings timeoutMs(double v) { timeoutMs = v; return this; }
        /** retries of a 429 / 5xx / unreachable answer (default 4, 0..4) */
        public Settings maxRetries(int v) { maxRetries = v; return this; }
        /** the clock in milliseconds (tests) */
        public Settings now(DoubleSupplier v) { now = v; return this; }
        /** told about every report dropped or not accepted */
        public Settings onError(Consumer<Throwable> v) { onError = v; return this; }
        /** your own HTTP stack, or a fake (tests); default no proxy, no redirect */
        public Settings transport(Transport v) { transport = v; return this; }
    }

    private final String url, org;
    private final byte[] key;
    private final Duration timeout;
    private final int maxRetries;
    private final DoubleSupplier clock;
    private final Consumer<Throwable> userOnErr;
    private final Transport transport;
    private final ScheduledThreadPoolExecutor exec;
    /** multiplies the retry waits (tests) */
    volatile double delayScale = 1;

    private final Object mu = new Object();
    private int waiting, open, running;

    public DecoyReporter(Settings s) {
        if (s == null) throw new IllegalArgumentException("decoy reporter: settings are required");
        url = Wire.checkUrl(s.reportUrl, "decoy reporter", "reportUrl");
        if (s.orgId == null || !Wire.UUID.matcher(s.orgId).matches()) throw new IllegalArgumentException("decoy reporter: orgId must be a UUID");
        byte[] k = Wire.decodeKey(s.tripKey);
        if (k == null || k.length < 32) throw new IllegalArgumentException("decoy reporter: tripKey is required (base64url, at least 32 bytes, from the mint response)");
        org = s.orgId;
        key = k;
        timeout = Duration.ofMillis((long) Wire.clamp(s.timeoutMs, 5000, 100, 30000));
        maxRetries = Math.max(0, Math.min(s.maxRetries, 4));
        clock = s.now != null ? s.now : () -> (double) System.currentTimeMillis();
        userOnErr = s.onError;
        exec = new ScheduledThreadPoolExecutor(16, Console.daemons("xdefend-decoy"));
        exec.setKeepAliveTime(30, TimeUnit.SECONDS);
        exec.allowCoreThreadTimeOut(true);
        transport = s.transport != null ? s.transport : Transport.http(timeout, null);
    }

    private void onError(Throwable e) {
        if (userOnErr == null) return;
        try {
            userOnErr.accept(e);
        } catch (RuntimeException ignored) {
            // never reaches the sender
        }
    }

    /** reports one touch of a {@code decoy_hit} event (its ref is the decoy id); anything else is ignored */
    public void trip(Event e) {
        if (e == null || !"decoy_hit".equals(e.type())) return;
        trip(e.ref(), new ReportInfo(e.ip(), e.asn(), e.country(), e.userAgent(), e.method(), e.path()));
    }

    /** reports one touch (signed) in the background; returns at once */
    public void trip(String decoyId, ReportInfo req) {
        synchronized (mu) {
            if (open >= MAX_OUTSTANDING) {
                onError(new IllegalStateException("decoy reporter: too many reports outstanding; this one is dropped"));
                return;
            }
            open++;
        }
        byte[] body;
        try {
            ReportInfo r = req == null ? new ReportInfo("", 0, "", "", "", "/") : req;
            Console.Src src = new Console.Src(r.ip(), r.asn(), r.country(), r.userAgent(), r.method(), pathOnly(r.path()));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("v", 1);
            m.put("orgId", org);
            m.put("decoyId", decoyId == null ? "" : decoyId);
            m.put("tripId", Wire.uuid4());
            m.put("observedAt", Wire.iso(now()));
            m.put("source", src.json(false));
            body = Json.write(m);
        } catch (RuntimeException e) {
            synchronized (mu) {
                open--;
            }
            onError(e);
            return;
        }
        submit(() -> step(body, 0, 0), 0);
    }

    private double now() {
        double v = clock.getAsDouble();
        return Double.isNaN(v) || Double.isInfinite(v) ? System.currentTimeMillis() : v;
    }

    /** the path without query, fragment or ;params */
    static String pathOnly(String p) {
        String s = p == null || p.isEmpty() ? "/" : p;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '?' || c == '#') { s = s.substring(0, i); break; }
        }
        // each segment's ;params cut too (a jsessionid never leaves the server), as the guard's reported paths
        StringBuilder b = new StringBuilder(s.length());
        boolean skip = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '/') skip = false;
            else if (c == ';') skip = true;
            if (!skip) b.append(c);
        }
        return b.length() == 0 ? "/" : b.toString();
    }

    private void submit(Runnable f, double delayMs) {
        synchronized (mu) {
            running++;
        }
        exec.schedule(() -> {
            try {
                f.run();
            } catch (RuntimeException e) {
                onError(e);
            } finally {
                synchronized (mu) {
                    running--;
                }
            }
        }, (long) Math.max(0, Math.ceil(delayMs)), TimeUnit.MILLISECONDS);
    }

    /** one attempt, signed afresh (a new t), same body and trip id; [status, retry-after ms or -1] */
    private double[] attempt(byte[] body) {
        long t = (long) Math.floor(now() / 1000);
        Map<String, String> h = new LinkedHashMap<>();
        h.put("content-type", "application/json");
        h.put(SIGNATURE_HEADER, "t=" + t + ",v1=" + Wire.hex(Wire.hmac(key, (t + ".").getBytes(StandardCharsets.US_ASCII), body)));
        try {
            Transport.Reply r = transport.post(url, h, body, timeout, 0);
            if (r == null) return new double[] {0, -1};
            double ra = -1;
            String v = r.first("retry-after");
            if (v != null) {
                try {
                    double d = Double.parseDouble(v.trim());
                    if (d >= 0 && !Double.isInfinite(d)) ra = d * 1000;
                } catch (NumberFormatException ignored) {
                    // an HTTP date: not honoured (the backoff applies)
                }
            }
            return new double[] {r.status, ra};
        } catch (IOException | RuntimeException e) {
            onError(e);
            return new double[] {0, -1};
        }
    }

    private void step(byte[] body, int i, double spent) {
        boolean done = true;
        try {
            double[] a = attempt(body);
            int status = (int) a[0];
            boolean retryable = status == 0 || status == 429 || status >= 500;
            if (retryable && i < maxRetries) {
                double backoff = Math.min(1000 * Math.pow(2, i), RETRY_MAX_WAIT_MS);
                double wait = Math.min(Math.max(a[1] < 0 ? 0 : a[1], backoff) + Wire.random(250), RETRY_MAX_WAIT_MS + 250);
                if (spent + wait <= RETRY_BUDGET_MS) {
                    boolean full;
                    synchronized (mu) {
                        full = waiting >= MAX_WAITING;
                        if (!full) waiting++;
                    }
                    if (full) {
                        onError(new IllegalStateException("decoy reporter: too many reports waiting to retry; this one is dropped"));
                    } else {
                        done = false;
                        submit(() -> {
                            synchronized (mu) {
                                waiting--;
                            }
                            step(body, i + 1, spent + wait);
                        }, wait * delayScale);
                        return;
                    }
                }
            }
            if (retryable) onError(new IllegalStateException("decoy reporter: report not accepted (status " + status + ")"));
        } finally {
            if (done) {
                synchronized (mu) {
                    open--;
                }
            }
        }
    }

    /** waits at most timeoutMs for every report still queued, in flight or waiting to retry; true when nothing is left */
    public boolean drain(long timeoutMs) {
        long end = System.nanoTime() + Math.max(0, timeoutMs) * 1_000_000L;
        while (true) {
            synchronized (mu) {
                if (open == 0 && running == 0) return true;
            }
            if (System.nanoTime() - end > 0) return false;
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }
}
