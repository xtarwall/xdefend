package com.xtarwall.xdefend.console;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.DecoyGuard;
import com.xtarwall.xdefend.Info;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.XDefend;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The decoy reporter (raw trip key, same trip id on every retry, caps) and the artifact's own JSON. */
class DecoyAndJsonTest {
    final List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());

    DecoyReporter.Settings settings(Fake f) {
        return new DecoyReporter.Settings().reportUrl("https://console.example/api/trip").orgId(Fake.ORG).tripKey(Fake.TRIP_KEY)
                .transport(f).onError(errs::add);
    }

    @Test
    void decoyTouchWireAndRetries() {
        Fake f = new Fake();
        int[] n = {0};
        f.responder = c -> new Transport.Reply(++n[0] == 1 ? 429 : n[0] == 2 ? 503 : 202, Map.of("Retry-After", List.of("0")), null);
        DecoyReporter d = new DecoyReporter(settings(f));
        d.delayScale = 0.001;
        d.trip("decoy-1", new ReportInfo("203.0.113.9", 0, "", "t/1", "GET", "/wp-admin;jsessionid=S/x?y=1"));
        assertTrue(d.drain(5000));
        assertEquals(3, f.calls.size());
        Fake.Call c = f.calls.get(0);
        assertEquals("https://console.example/api/trip", c.url);
        String sig = c.headers.get(DecoyReporter.SIGNATURE_HEADER);
        long t = Long.parseLong(sig.substring(2, sig.indexOf(',')));
        assertEquals("t=" + t + ",v1=" + Wire.sign(Fake.TRIP, t, c.raw), sig, "signed with the raw trip key");
        assertEquals("decoy-1", c.json.get("decoyId"));
        assertEquals(Map.of("ip", "203.0.113.9", "userAgent", "t/1", "method", "GET", "path", "/wp-admin"), c.json.get("source"));
        for (Fake.Call x : f.calls) assertEquals(c.body, x.body, "the same trip id and body on every attempt");
        assertTrue(errs.isEmpty(), errs.toString());
        // the settings are checked
        assertThrows(IllegalArgumentException.class, () -> new DecoyReporter(settings(f).reportUrl("http://console.example")));
        assertThrows(IllegalArgumentException.class, () -> new DecoyReporter(settings(f).tripKey("c2hvcnQ")));
    }

    @Test
    void decoyHitEventsFromTheGuardAreReported() {
        Fake f = new Fake();
        DecoyReporter d = new DecoyReporter(settings(f));
        XDefend g = XDefend.create(new Options().hints(false).mode(Mode.BLOCK)
                .decoys(DecoyGuard.builder().route("decoy-admin", "/old-admin").build())
                .onEvent(e -> d.trip(e)));
        g.decide(Info.of("GET", "/old-admin?q=1").ip("203.0.113.9").header("user-agent", "t/1"));
        g.decide(Info.of("GET", "/.env").ip("203.0.113.8"));
        assertTrue(d.drain(5000));
        assertEquals(1, f.calls.size(), "only decoy_hit events");
        assertEquals("decoy-admin", f.calls.get(0).json.get("decoyId"));
        // REVIEW-AUTO-XD034 4 on the decoy channel: the event's path is decoded, so nothing after a ';' is sent
        assertEquals("/old-admin", DecoyReporter.pathOnly("/old-admin;token=x/S3CR3T/y"));
        assertEquals("/", DecoyReporter.pathOnly(";x"));
        f.calls.clear();
        // (a route decoy does not match a ';params' path; a canary-key hit can come on any path, decoded as here)
        d.trip("canary-1", new ReportInfo("203.0.113.7", 0, "", "", "GET", "/api;token=x/S3CR3T/y"));
        assertTrue(d.drain(5000));
        assertEquals(1, f.calls.size());
        assertTrue(!f.calls.get(0).body.contains("S3CR3T"), f.calls.get(0).body);
        assertEquals("/api", ((Map<?, ?>) f.calls.get(0).json.get("source")).get("path"));
    }

    @Test
    void decoyOutstandingCap() throws Exception {
        Fake f = new Fake();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        f.responder = c -> {
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        DecoyReporter d = new DecoyReporter(settings(f));
        for (int i = 0; i < DecoyReporter.MAX_OUTSTANDING + 2; i++) d.trip("x", src("10.0." + i / 200 + "." + i % 200));
        assertTrue(errs.isEmpty(), "never told on the request thread: " + errs);
        go.countDown();
        assertTrue(d.drain(10000));
        assertEquals(DecoyReporter.MAX_OUTSTANDING, f.calls.size());
        assertEquals(1, errs.size(), errs.toString());
        assertTrue(errs.get(0).getMessage().contains("too many reports outstanding; 2 dropped"), errs.toString());
    }

    static void trip(DecoyReporter d, String decoy, String ip, int i) {
        d.trip(decoy, src(ip));
        if (i % 100 == 99) assertTrue(d.drain(5000));
    }

    static ReportInfo src(String ip) { return new ReportInfo(ip, 0, "", "t/1", "GET", "/old-admin"); }

    /** REVIEW-AUTO-XD034 6: onError is never called on the request thread, nor under the reporter's lock */
    @Test
    void dropsAreCountedAndReportedOnceASecondFromTheReporterThread() throws Exception {
        Fake f = new Fake();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        f.responder = c -> {
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        Thread caller = Thread.currentThread();
        List<Thread> on = Collections.synchronizedList(new ArrayList<>());
        DecoyReporter d = new DecoyReporter(settings(f).onError(e -> {
            on.add(Thread.currentThread());
            errs.add(e);
        }));
        for (int i = 0; i < DecoyReporter.MAX_OUTSTANDING + 50; i++) d.trip("x", src("10.1." + i / 200 + "." + i % 200));
        assertTrue(errs.isEmpty(), "nothing on the request thread: " + errs);
        // the report runs on the reporter's executor (here every thread is held by the stalled fake until released;
        // the default transport's deadline bounds that wait)
        go.countDown();
        assertTrue(d.drain(10000));
        assertEquals(1, errs.size(), "one report for the spell, with a count: " + errs);
        assertTrue(errs.get(0).getMessage().contains("too many reports outstanding; 50 dropped"), errs.toString());
        assertTrue(!on.contains(caller));
    }

    /** REVIEW-AUTO-XD034 7: repeats of one (decoy, source) coalesce in the window; one network is capped like Console.event */
    @Test
    void touchesCoalescePerDecoyAndSourceAndNetworksAreCapped() {
        Fake f = new Fake();
        double[] now = {1_000_000};
        DecoyReporter d = new DecoyReporter(settings(f).now(() -> now[0]));
        for (int i = 0; i < 50; i++) d.trip("decoy-a", src("203.0.113.9"));
        d.trip("decoy-b", src("203.0.113.9"));
        d.trip("decoy-a", src("203.0.113.10"));
        d.trip("decoy-a", src("2001:db8::1"));
        d.trip("decoy-a", src("2001:db8::1:2")); // same /64
        assertTrue(d.drain(5000));
        assertEquals(4, f.calls.size(), "one per (decoy, source key) in the window");
        now[0] += 5001;
        d.trip("decoy-a", src("203.0.113.9"));
        assertTrue(d.drain(5000));
        assertEquals(5, f.calls.size(), "the window ended: the next touch is sent");
        // one /24 holds at most 312 sources in the window, one /16 at most 500 (drained every 100: the outstanding cap
        // of 256 is not what is tested here)
        f.calls.clear();
        now[0] += 60000;
        for (int i = 0; i < 320; i++) trip(d, "decoy-d", "192.0.2." + i % 256, i);
        for (int i = 0; i < 100; i++) trip(d, "decoy-e", "192.0.2." + i, i);
        assertTrue(d.drain(10000));
        assertEquals(312, f.calls.size(), "at most 312 from one /24 (repeats coalesced)");
        f.calls.clear();
        for (int i = 0; i < 600; i++) trip(d, "decoy-f", "198.51." + (100 + i / 200) + "." + i % 200, i);
        assertTrue(d.drain(10000));
        assertEquals(500, f.calls.size(), "at most 500 from one /16");
        assertTrue(d.drain(3000));
        long deadline = System.currentTimeMillis() + 3000;
        while (errs.size() < 2 && System.currentTimeMillis() < deadline) Thread.onSpinWait();
        assertTrue(errs.toString().contains("from one network; 44 dropped"), errs.toString());
        assertTrue(errs.toString().contains("from one wide network; 100 dropped"), errs.toString());
    }

    @Test
    void jsonIsJsonStringifyAndBoundedJsonParse() throws Exception {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("a", "x/\u00e9\"\\\n\u0001\ud800");
        m.put("n", 3);
        m.put("z", null);
        m.put("l", List.of(true, false));
        assertEquals("{\"a\":\"x/\u00e9\\\"\\\\\\n\\u0001\\ud800\",\"n\":3,\"z\":null,\"l\":[true,false]}", new String(Json.write(m), StandardCharsets.UTF_8));
        @SuppressWarnings("unchecked")
        Map<String, Object> p = (Map<String, Object>) Json.parse(" {\"a\":1,\"b\":[1.5e2,-0,\"\\u00e9\\/\"],\"a\":{\"c\":null}} ");
        assertEquals(Map.of("c", Collections.emptyMap()).keySet(), ((Map<?, ?>) p.get("a")).keySet(), "the last duplicate wins");
        assertEquals(List.of(150.0, -0.0, "\u00e9/"), p.get("b"));
        for (String bad : new String[] {"", "{", "{'a':1}", "[1,]", "01", "1.", "+1", "\"\t\"", "\"\\x\"", "[1]x", "NaN", "\"\\u00g0\"",
                "[".repeat(65) + "]".repeat(65)}) {
            assertThrows(Json.NotJson.class, () -> Json.parse(bad), bad);
        }
        Json.parse("[".repeat(64) + "]".repeat(64));
    }
}
