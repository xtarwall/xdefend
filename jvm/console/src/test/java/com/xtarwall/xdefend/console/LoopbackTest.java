package com.xtarwall.xdefend.console;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.XDefend;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The default transport against one real loopback server: signed POSTs, a real timeout, no redirect, no proxy, the 1 MB cap. */
class LoopbackTest {
    HttpServer server;
    String base;
    final List<String> hits = Collections.synchronizedList(new ArrayList<>());
    final List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String p = ex.getRequestURI().getPath();
            byte[] in = ex.getRequestBody().readAllBytes();
            hits.add(p + " " + ex.getRequestHeaders().getFirst(Console.SIGNATURE_HEADER) + " " + new String(in, StandardCharsets.UTF_8));
            if (p.startsWith("/slow/")) {
                try {
                    Thread.sleep(1500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (p.startsWith("/redirect/")) {
                ex.getResponseHeaders().add("Location", base + "/elsewhere");
                ex.sendResponseHeaders(302, -1);
                ex.close();
                return;
            }
            long t = System.currentTimeMillis() / 1000;
            String json = p.startsWith("/big/") ? "{\"orgId\":\"" + Fake.ORG + "\",\"mode\":\"block\",\"pad\":\"" + "x".repeat(1000001) + "\"}"
                    : "{\"orgId\":\"" + Fake.ORG + "\",\"mode\":\"block\"}";
            byte[] out = json.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add(Console.SIGNATURE_HEADER, "t=" + t + ",v1=" + Wire.sign(Fake.KEY, t, out));
            ex.sendResponseHeaders(200, out.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(out);
            } catch (IOException ignored) {
                // the reporter stops reading past the cap
            }
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() { server.stop(0); }

    Console console(String prefix) {
        return new Console(new Console.Settings().consoleUrl(base + prefix).orgId(Fake.ORG).tripKey(Fake.TRIP_KEY).pullSeconds(0)
                .coalesceMs(0).timeoutMs(300).onError(errs::add));
    }

    @Test
    void signedEventAndVerifiedAnswerOverRealHttp() {
        String oldProxy = System.getProperty("http.proxyHost");
        System.setProperty("http.proxyHost", "203.0.113.1"); // never used: the client has NO_PROXY
        System.setProperty("http.proxyPort", "9");
        try {
            Console c = console("/ok");
            XDefend g = XDefend.create(new Options().reporter(c).hints(false));
            c.event("secrets.dotenv", "observed", new ReportInfo("10.0.0.1", 0, "", "t/1", "GET", "/.env"));
            assertTrue(c.drain(5000));
            assertEquals(1, hits.size(), hits.toString());
            String[] h = hits.get(0).split(" ", 3);
            assertEquals("/ok/api/defend/event", h[0]);
            long t = Long.parseLong(h[1].substring(2, h[1].indexOf(',')));
            assertEquals("t=" + t + ",v1=" + Wire.sign(Fake.KEY, t, h[2].getBytes(StandardCharsets.UTF_8)), h[1]);
            assertEquals(Mode.BLOCK, g.mode(), "the signed answer applied");
            assertTrue(errs.isEmpty(), errs.toString());
        } finally {
            if (oldProxy == null) System.clearProperty("http.proxyHost");
            else System.setProperty("http.proxyHost", oldProxy);
            System.clearProperty("http.proxyPort");
        }
    }

    @Test
    void timeoutIsRetryableAndRedirectsAreNeverFollowed() throws Exception {
        Console slow = console("/slow");
        slow.delayScale = 0.001;
        XDefend.create(new Options().reporter(slow).hints(false));
        slow.event("r", "observed", new ReportInfo("10.0.0.1", 0, "", "", "GET", "/"));
        assertTrue(slow.drain(15000));
        assertEquals(4, hits.size(), "first send + 3 retries after a real timeout: " + hits);
        String id = hits.get(0).split(" ", 3)[2];
        for (String x : hits) assertEquals(id, x.split(" ", 3)[2], "the same batch every time");
        assertTrue(errs.get(errs.size() - 1).getMessage().contains("event not accepted (status 0)"), errs.toString());
        hits.clear();
        errs.clear();
        Console redir = console("/redirect");
        XDefend g = XDefend.create(new Options().reporter(redir).hints(false));
        redir.event("r", "observed", new ReportInfo("10.0.0.1", 0, "", "", "GET", "/"));
        assertTrue(redir.drain(5000));
        assertEquals(1, hits.size(), "the 302 is the answer, never followed: " + hits);
        assertEquals(Mode.OBSERVE, g.mode());
        assertTrue(errs.get(0).getMessage().contains("event refused (status 302)"), errs.toString());
    }

    @Test
    void anAnswerPastOneMegabyteIsNeverRead() throws Exception {
        Console c = console("/big");
        XDefend g = XDefend.create(new Options().reporter(c).hints(false));
        c.event("r", "observed", new ReportInfo("10.0.0.1", 0, "", "", "GET", "/"));
        assertTrue(c.drain(5000));
        assertEquals(Mode.OBSERVE, g.mode());
        Transport.Reply r = Transport.http(Duration.ofSeconds(2), null).post(base + "/big/x", Map.of(), new byte[0], Duration.ofSeconds(2), Console.MAX_ANSWER);
        assertEquals(200, r.status());
        assertNull(r.body(), "a declared length past the cap is not read");
    }
}
