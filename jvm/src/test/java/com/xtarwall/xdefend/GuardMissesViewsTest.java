package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

// A report-only body view must never suppress a hard rule that matches a LATER view of the same body.
// Mirrors front/test/regressions.test.js "finding 2". On the pre-fix code matchBody returned on the first
// matching view even when it was the soft xss.stored-script content hit, so rule=xss.stored-script with no 403.
class GuardMissesViewsTest {
    static final String META = "http://169.254.169.254/latest";

    static Object doc(String json) {
        try {
            return Js.jsonParse(json);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static XDefend blockGuard() {
        return XDefend.create(new Options().hints(false).mode(Mode.BLOCK));
    }

    static Decision decideViews(XDefend g, String ip, List<Object> views) {
        Info in = Info.of("POST", "/x");
        in.ip(ip);
        in.body = new XDefend.BodyViews(views, false);
        return g.decide(in);
    }

    @Test
    void softViewDoesNotSuppressLaterHard() {
        XDefend g = blockGuard();
        Object soft = doc("{\"body\":\"<script>x</script>\"}");
        Object hard = doc("{\"u\":\"" + META + "\"}");

        Decision d = decideViews(g, "203.0.113.9", List.of(soft, hard));
        assertEquals("ssrf.metadata-host", d.rule(), "the later view SSRF refusal must win over the first view content report");
        assertEquals(403, d.respond().status());

        // reverse order: the hard view decides at once
        d = decideViews(g, "203.0.113.10", List.of(hard, soft));
        assertEquals("ssrf.metadata-host", d.rule());
        assertEquals(403, d.respond().status());
    }

    @Test
    void softOnlyReportsNeverRefuses() {
        XDefend g = blockGuard();
        Decision d = decideViews(g, "203.0.113.11", List.of(doc("{\"body\":\"<script>x</script>\"}"), doc("{\"body\":\"hello\"}")));
        assertNull(d.respond(), "a content field is never refused in block mode");
        assertEquals("xss.stored-script", d.rule());
    }

    // No shared state leaks across concurrent requests: a never-markup refusal (name field) and a content report
    // (body field) fired in parallel must each keep their own verdict.
    @Test
    void concurrentNoStateLeak() throws InterruptedException {
        XDefend g = blockGuard();
        int n = 40;
        List<Thread> ts = new ArrayList<>();
        AtomicReference<String> leak = new AtomicReference<>(null);
        for (int i = 0; i < n; i++) {
            final int k = i;
            ts.add(new Thread(() -> {
                Decision d = decideViews(g, "198." + (k % 200 + 1) + ".100.1", List.of(doc("{\"u\":\"http://169.254.169.254/latest/meta-data/\"}")));
                if (d.respond() == null || d.respond().status() != 403 || !"ssrf.metadata-host".equals(d.rule())) {
                    leak.compareAndSet(null, "refusal leaked: rule=" + d.rule() + " respond=" + d.respond());
                }
            }));
            ts.add(new Thread(() -> {
                Decision d = decideViews(g, "198." + (k % 200 + 1) + ".100.2", List.of(doc("{\"body\":\"<script>x</script>\"}")));
                if (d.respond() != null) {
                    leak.compareAndSet(null, "report leaked a refusal: rule=" + d.rule());
                }
            }));
        }
        for (Thread t : ts) t.start();
        for (Thread t : ts) t.join();
        assertNull(leak.get(), leak.get());
    }
}
