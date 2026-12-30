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
