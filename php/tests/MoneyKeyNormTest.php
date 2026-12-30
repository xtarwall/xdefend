<?php

declare(strict_types=1);

// PHP-ONLY (money.negative-amount): php_register_variable normalises an incoming variable's
// BASE name (before the first '[') — leading spaces stripped, ' ' and '.' turned into '_' — so a real PHP app sees
// "seat.count", "+tip" and "unit+price" as seat_count / tip / unit_price. The query detection normalises the base the
// same way and then runs the same segment walk, so a flat money name under a signed value still fires while a bracketed
// FILTER (price[gte]=-10) and a signed-delta name (tip_adjustment) do not. The JS oracle does NOT normalise keys, so
// this case is PHP-local and is marked N/A for the other ports (they share the test fixture but skip it).
use XDefend\XDefend;

function mkn_fires(string $url): bool
{
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    $d = $g->decide(['method' => 'POST', 'url' => $url, 'headers' => [], 'ip' => '203.0.113.9']);
    return ($d['rule'] ?? null) === 'money.negative-amount';
}

T::test('money key normalization (PHP only): a flat money name under a space/dot/plus still fires', static function (): void {
    foreach (['/pay?+tip=-5', '/pay?seat.count=-1', '/pay?unit+price=-5', '/pay?amount=-5', '/pay?items[0][unit_price]=-5', '/pay?order.tip=-5', '/pay?unit_price=-5', '/pay?unitPrice=-5'] as $u) {
        T::ok(mkn_fires($u), "must fire: $u");
    }
});

T::test('money key normalization (PHP only): signed-delta names and bracketed filters do NOT fire (FP=0)', static function (): void {
    foreach (['/pay?tip_adjustment=-5', '/pay?seat_delta=-1', '/pay?balance_change=-5', '/pay?price[gte]=-10', '/pay?tip.note=-5', '/pay?count=-1', '/pay?note=-5'] as $u) {
        T::ok(!mkn_fires($u), "must not fire: $u");
    }
});
