package com.xtarwall.xdefend.console;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Executor;

/**
 * How the console artifact sends one signed POST. The default is {@link #http} ({@code java.net.http.HttpClient} with
 * no proxy of any kind and no redirect followed); tests, or your own HTTP stack, pass another one. A transport throws
 * {@link IOException} for an unreachable / timed-out console (the reporter treats it as status 0, retryable).
 */
public interface Transport {
    /**
     * One POST of exactly these body bytes with these headers, within timeout. {@code maxBody}: a 200 answer whose declared
     * Content-Length is larger is not read (body null); otherwise at most maxBody + 1 bytes are read.
     */
    Reply post(String url, Map<String, String> headers, byte[] body, Duration timeout, int maxBody) throws IOException;

    /** What came back: the status, the headers (lower-case names, every value) and the body bytes read (null = not read). */
    final class Reply {
        final int status;
        final Map<String, List<String>> headers;
        final byte[] body;

        public Reply(int status, Map<String, List<String>> headers, byte[] body) {
            this.status = status;
            Map<String, List<String>> h = new TreeMap<>();
            if (headers != null) for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey() == null || e.getValue() == null) continue;
                h.computeIfAbsent(e.getKey().toLowerCase(Locale.ROOT), k -> new java.util.ArrayList<>()).addAll(e.getValue());
            }
            this.headers = Collections.unmodifiableMap(h);
            this.body = body;
        }

        public int status() { return status; }
        public Map<String, List<String>> headers() { return headers; }
        public byte[] body() { return body; }

        List<String> all(String name) {
            List<String> v = headers.get(name);
            return v == null ? Collections.emptyList() : v;
        }

        String first(String name) {
            List<String> v = all(name);
            return v.isEmpty() ? null : v.get(0);
        }
    }

    /**
     * The default transport: one {@code HttpClient} with {@link HttpClient.Builder#proxy} set to
     * {@link HttpClient.Builder#NO_PROXY} (no system or environment proxy), {@link HttpClient.Redirect#NEVER} (a 3xx is the
     * answer, never followed: the signed telemetry goes only to the configured console) and a connect timeout.
     */
    static Transport http(Duration connectTimeout, Executor executor) {
        HttpClient.Builder b = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(connectTimeout);
        if (executor != null) b.executor(executor);
        HttpClient client = b.build();
        return (url, headers, body, timeout, maxBody) -> {
            HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(url)).timeout(timeout).POST(HttpRequest.BodyPublishers.ofByteArray(body));
            for (Map.Entry<String, String> e : headers.entrySet()) rb.header(e.getKey(), e.getValue());
            HttpResponse<InputStream> res;
            try {
                res = client.send(rb.build(), HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
            try (InputStream in = res.body()) {
                byte[] read = null;
                long declared = res.headers().firstValueAsLong("content-length").orElse(-1);
                if (res.statusCode() == 200 && declared <= maxBody) read = readAtMost(in, maxBody + 1);
                return new Reply(res.statusCode(), res.headers().map(), read);
            }
        };
    }

    /** at most n bytes of in */
    static byte[] readAtMost(InputStream in, int n) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(Math.min(n, 8192));
        byte[] buf = new byte[8192];
        int left = n;
        while (left > 0) {
            int k = in.read(buf, 0, Math.min(buf.length, left));
            if (k < 0) break;
            out.write(buf, 0, k);
            left -= k;
        }
        return out.toByteArray();
    }
}
