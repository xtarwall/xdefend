package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** neverHold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json). */
class NeverHoldTest {
    static Js.JsObject cases() throws Exception {
        return ConformanceTest.o(ConformanceTest.load("conformance/never-hold-cases.json"));
    }

    static Options rate(Js.JsObject c) {
        Js.JsObject rl = ConformanceTest.o(c.get("rateLimit"));
        return new Options().mode(Mode.BLOCK).hints(false)
                .rateLimit(Spec.num(rl.get("matches")), Spec.num(rl.get("perSeconds")), Spec.num(rl.get("holdSeconds")));
    }

    @Test
    void sequences() throws Exception {
        Js.JsObject c = cases();
        for (Object x : ConformanceTest.l(c.get("sequences"))) {
            Js.JsObject s = ConformanceTest.o(x);
            double[] now = {0};
            Options o = rate(c).neverHold(s.get("neverHold")).now(() -> now[0]);
            if (s.get("maxSources") != null) o.maxSources(Spec.num(s.get("maxSources")));
            XDefend g = XDefend.create(o);
            List<Object> steps = ConformanceTest.l(s.get("steps"));
            for (int i = 0; i < steps.size(); i++) {
                Js.JsObject st = ConformanceTest.o(steps.get(i));
                now[0] = Spec.num(st.get("at"));
                Js.JsObject req = ConformanceTest.o(st.get("request"));
                Decision d = g.decide(ConformanceTest.info(req));
                Js.JsObject want = ConformanceTest.o(st.get("expect"));
                assertTrue(ConformanceTest.same(d, want),
                        s.get("id") + " step " + i + ": got " + ConformanceTest.show(d) + " want " + Js.jsonStringify(st.get("expect")));
                if (want.get("sources") != null) {
                    Js.JsObject srcWant = ConformanceTest.o(want.get("sources"));
                    java.util.Map<String, Number> src = g.sources();
                    assertEquals(Spec.num(srcWant.get("counting")), src.get("counting").intValue(), s.get("id") + " step " + i + " counting");
                    assertEquals(Spec.num(srcWant.get("held")), src.get("held").intValue(), s.get("id") + " step " + i + " held");
                }
                if (want.get("isHeld") != null) {
                    assertEquals(Boolean.TRUE.equals(want.get("isHeld")), g.isHeld((String) req.get("ip")), s.get("id") + " step " + i + " isHeld");
                }
            }
        }
    }

    @Test
    void reports() throws Exception {
        Js.JsObject c = cases();
        for (Object x : ConformanceTest.l(c.get("reports"))) {
            Js.JsObject r = ConformanceTest.o(x);
            List<Event> events = new ArrayList<>();
            XDefend g = XDefend.create(rate(c).neverHold(r.get("neverHold")).onEvent(events::add));
            Decision d = g.decide(ConformanceTest.info(ConformanceTest.o(r.get("request"))));
            assertNotNull(d.respond(), (String) r.get("id"));
            assertEquals(403, d.respond().status(), (String) r.get("id"));
            Event ev = null;
            for (Event e : events) if ("rule_match".equals(e.type())) { ev = e; break; }
            assertNotNull(ev, r.get("id") + ": the match is still reported");
            Js.JsObject want = ConformanceTest.o(r.get("expect"));
            assertEquals(want.get("ruleId"), ev.ruleId(), (String) r.get("id"));
            assertEquals(Boolean.TRUE.equals(want.get("neverHold")), ev.neverHold(), (String) r.get("id"));
        }
    }

    @Test
    void wrongEntryStopsAtStart() throws Exception {
        Js.JsObject c = cases();
        for (Object x : ConformanceTest.l(c.get("refused"))) {
            Object raw = ConformanceTest.o(x).get("neverHold");
            IllegalArgumentException err = assertThrows(IllegalArgumentException.class,
                    () -> XDefend.create(new Options().neverHold(raw)));
            assertTrue(err.getMessage().contains("neverHold"), raw + ": " + err.getMessage());
        }
        XDefend.create(new Options().neverHold(List.of()));
        XDefend.create(new Options());
    }

    @Test
    void atMost256Entries() {
        List<String> many = new ArrayList<>();
        for (int i = 0; i < 256; i++) many.add("192.0.2." + (i % 256));
        XDefend.create(new Options().neverHold(many));
        many.add("192.0.3.1");
        IllegalArgumentException err = assertThrows(IllegalArgumentException.class,
                () -> XDefend.create(new Options().neverHold(many)));
        assertTrue(err.getMessage().contains("at most 256"), err.getMessage());
    }

    @Test
    void addressIsTheOneTheHoldAlreadyUsesWithProxyHops() throws Exception {
        Js.JsObject c = cases();
        AtomicReference<XDefend> box = new AtomicReference<>();
        java.util.function.BiFunction<String, String, Integer> run = (url, xff) -> {
            XDefend g = box.get();
            String ip = g.ipFrom("10.0.0.1", xff);
            Decision d = g.decide(Info.of("GET", url).ip(ip));
            return d.respond() == null ? 200 : d.respond().status();
        };
        box.set(XDefend.create(rate(c).proxyHops(1).neverHold(List.of("203.0.113.10"))));
        for (int i = 0; i < 3; i++) assertEquals(403, run.apply("/.env", "198.51.100.1, 203.0.113.10"), "listed match " + i);
        assertEquals(200, run.apply("/", "198.51.100.1, 203.0.113.10"));
        box.set(XDefend.create(rate(c).proxyHops(1).neverHold(List.of("203.0.113.10"))));
        String spoof = "203.0.113.10, 198.51.100.9";
        assertEquals(403, run.apply("/.env", spoof));
        assertEquals(403, run.apply("/.env", spoof));
        assertEquals(429, run.apply("/", spoof));
    }
}
