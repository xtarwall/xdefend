package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** onInternalError: what happens to a request the guard ITSELF fails on (conformance/internal-error-cases.json). */
class InternalErrorTest {
    static XDefend failing(String fault, Options o) throws Exception {
        if (fault.equals("rule")) {
            XDefend g = XDefend.create(o.hints(false));
            g.rules.clear();
            g.rules.add(new Rules.Rule("test.throws", "x", "x", c -> { throw new IllegalStateException("secret detail"); }, null));
            return g;
        }
        DecoyGuard d = DecoyGuard.builder().route("r1", "/old-admin").build();
        Field f = DecoyGuard.class.getDeclaredField("routes");
        f.setAccessible(true);
        f.set(d, null); // the decoy check throws
        return XDefend.create(o.hints(false).decoys(d));
    }

    @Test
    void sharedCases() throws Exception {
        Js.JsObject doc = ConformanceTest.o(ConformanceTest.load("conformance/internal-error-cases.json"));
        Js.JsObject defaults = ConformanceTest.o(ConformanceTest.o(doc.get("defaults")).get("jvm"));
        int n = 0;
        for (String fault : List.of("rule", "decoys")) for (Object x : ConformanceTest.l(doc.get("cases"))) {
            Js.JsObject c = ConformanceTest.o(x), want = ConformanceTest.o(c.get("expect"));
            String id = fault + " " + c.get("id");
            AtomicInteger told = new AtomicInteger();
            Options o = new Options().mode(c.get("mode").equals("block") ? Mode.BLOCK : Mode.OBSERVE).onError(e -> told.incrementAndGet());
            if (c.get("option") instanceof String) o.onInternalError(InternalError.valueOf(((String) c.get("option")).toUpperCase(java.util.Locale.ROOT)));
            else if (want.keys.contains("allow")) want = ConformanceTest.o(want.get((String) defaults.get(fault)));
            Decision d = failing(fault, o).decide(Info.of("GET", "/hello").ip("203.0.113.7"));
            if (want.get("respond") == Js.NULL || want.get("respond") == null) assertNull(d.respond(), id);
            else {
                assertEquals(403, d.respond().status(), id);
                assertEquals("Forbidden", d.respond().text(), id);
            }
            if (want.keys.contains("rule")) assertEquals(want.get("rule") == Js.NULL ? null : want.get("rule"), d.rule(), id);
            assertEquals(1, told.get(), id);
            n++;
        }
        assertEquals(12, n);
    }

    @Test
    void bodiesTheRulesMustRead() throws Exception {
        List<?> bodies = ConformanceTest.l(ConformanceTest.o(ConformanceTest.load("conformance/internal-error-cases.json")).get("bodies"));
        assertTrue(bodies.size() >= 10);
        for (Object x : bodies) {
            String name = (String) ConformanceTest.o(x).get("name");
            String body = new String(java.util.Base64.getDecoder().decode((String) ConformanceTest.o(x).get("body64")), java.nio.charset.StandardCharsets.UTF_8);
            AtomicInteger told = new AtomicInteger();
            XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).hints(false).onInternalError(InternalError.ALLOW).onError(e -> told.incrementAndGet()));
            Decision d = g.decide(Info.of("POST", "/order").header("content-type", "application/json").body(body));
            assertTrue(d.respond() != null && d.respond().status() == 403, name);
            assertEquals(0, told.get(), name);
        }
    }

    @Test
    void nullStopsAtStart() {
        assertTrue(assertThrows(IllegalArgumentException.class, () -> new Options().onInternalError(null)).getMessage().contains("onInternalError must be"));
    }
}
