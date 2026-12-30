<?php

declare(strict_types=1);

use XDefend\Body;
use XDefend\XDefend;

// A report-only body view must never suppress a hard rule that matches a LATER view of the same body.
// Mirrors front/test/regressions.test.js "finding 2". On the pre-fix code matchInfo returned on the first
// matching view even when it was the soft xss.stored-script content hit, so rule=xss.stored-script with no 403.
T::test('guard-misses: a report-only body view never suppresses a later view hard refusal', static function (): void {
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    $soft = Body::info('json', null, '{"body":"<script>x</script>"}', true, 'application/json', 102400)[0][0];
    $hard = Body::info('json', null, '{"u":"http://169.254.169.254/latest"}', true, 'application/json', 102400)[0][0];

    $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.9', 'views' => [$soft, $hard]]);
    T::eq('ssrf.metadata-host', $d['rule'], 'the later view SSRF refusal must win over the first view content report');
    T::eq(403, $d['respond']['status']);

    // reverse order: the hard view decides at once
    $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.10', 'views' => [$hard, $soft]]);
    T::eq('ssrf.metadata-host', $d['rule']);
    T::eq(403, $d['respond']['status']);

    // soft-only: a content field is never refused in block mode (report-only)
    $soft2 = Body::info('json', null, '{"body":"hello"}', true, 'application/json', 102400)[0][0];
    $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.11', 'views' => [$soft, $soft2]]);
    T::eq(null, $d['respond'], 'a content field is never refused in block mode');
    T::eq('xss.stored-script', $d['rule']);
});

// PHP has no in-process parallelism: this is a SEQUENTIAL reuse test. One guard answers an alternating stream of a
// never-markup refusal (name) and a content report (body); each verdict must stay its own (the fix keeps the match
// context in a local $ctxOut, never on the shared guard, so one request never leaks into the next).
T::test('guard-misses: sequential reuse keeps each verdict (no state bleed between requests)', static function (): void {
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    // a hard refusal (SSRF) and a report-only content hit, reused sequentially, must each keep their own verdict
    $ssrf = Body::info('json', null, '{"u":"http://169.254.169.254/latest/meta-data/"}', true, 'application/json', 102400)[0][0];
    $body = Body::info('json', null, '{"body":"<script>x</script>"}', true, 'application/json', 102400)[0][0];
    for ($i = 0; $i < 40; $i++) {
        $r = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '198.' . ($i % 200 + 1) . '.100.1', 'views' => [$ssrf]]);
        T::eq(403, $r['respond']['status'] ?? null, 'hard refusal #' . $i);
        T::eq('ssrf.metadata-host', $r['rule']);
        $o = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '198.' . ($i % 200 + 1) . '.100.2', 'views' => [$body]]);
        T::eq(null, $o['respond'], 'content report #' . $i . ' must not be refused');
    }
});
