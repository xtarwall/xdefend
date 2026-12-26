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
        assertEquals(Map.of("ip", "203.0.113.9", "userAgent", "t/1", "method", "GET", "path", "/wp-admin/x"), c.json.get("source"));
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
        for (int i = 0; i < DecoyReporter.MAX_OUTSTANDING + 2; i++) d.trip("x", null);
        assertEquals(2, errs.size(), errs.toString());
        assertTrue(errs.get(0).getMessage().contains("too many reports outstanding"));
        go.countDown();
        assertTrue(d.drain(10000));
        assertEquals(DecoyReporter.MAX_OUTSTANDING, f.calls.size());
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
