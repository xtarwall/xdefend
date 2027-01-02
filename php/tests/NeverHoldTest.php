<?php

declare(strict_types=1);

// neverHold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json).

use XDefend\Globals;
use XDefend\XDefend;

$neverHoldCases = static function (): array {
    return json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/never-hold-cases.json'), true, 100, JSON_THROW_ON_ERROR);
};

T::test('neverHold: the shared sequences', static function () use ($neverHoldCases): void {
    $c = $neverHoldCases();
    foreach ($c['sequences'] as $s) {
        $t = 0;
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'rateLimit' => $c['rateLimit'], 'neverHold' => $s['neverHold'], 'now' => static function () use (&$t) {
            return $t;
        }]);
        foreach ($s['steps'] as $i => $st) {
            $t = $st['at'];
            $d = $g->decide($st['request']);
            T::eq($st['expect']['respond'], $d['respond'], $s['id'] . " step $i respond");
            T::eq($st['expect']['rule'], $d['rule'], $s['id'] . " step $i rule");
        }
    }
});

T::test('neverHold: a match is still reported, with a mark', static function () use ($neverHoldCases): void {
    $c = $neverHoldCases();
    foreach ($c['reports'] as $r) {
        $events = [];
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'rateLimit' => $c['rateLimit'], 'neverHold' => $r['neverHold'], 'onEvent' => static function (array $e) use (&$events): void {
            $events[] = $e;
        }]);
        $d = $g->decide($r['request']);
        T::eq(403, $d['respond']['status'] ?? null, $r['id']);
        $ev = null;
        foreach ($events as $e) {
            if (($e['type'] ?? null) === 'rule_match') {
                $ev = $e;
                break;
            }
        }
        T::ok($ev !== null, $r['id'] . ': the match is still reported');
        T::eq($r['expect']['ruleId'], $ev['ruleId'], $r['id']);
        T::eq($r['expect']['neverHold'], !empty($ev['neverHold']), $r['id']);
    }
});

T::test('neverHold: a wrong entry stops at start', static function () use ($neverHoldCases): void {
    $c = $neverHoldCases();
    foreach ($c['refused'] as $row) {
        $said = null;
        try {
            XDefend::create(['neverHold' => $row['neverHold']]);
        } catch (\InvalidArgumentException $e) {
            $said = $e->getMessage();
        }
        T::ok(is_string($said) && str_contains($said, 'neverHold'), json_encode($row['neverHold']));
    }
    XDefend::create(['neverHold' => []]);
    XDefend::create([]);
});

T::test('neverHold: at most 256 entries', static function (): void {
    $many = [];
    for ($i = 0; $i < 256; $i++) {
        $many[] = '192.0.2.' . ($i % 256);
    }
    XDefend::create(['neverHold' => $many]);
    $said = null;
    try {
        XDefend::create(['neverHold' => array_merge($many, ['192.0.3.1'])]);
    } catch (\InvalidArgumentException $e) {
        $said = $e->getMessage();
    }
    T::ok(is_string($said) && str_contains($said, 'at most 256'), (string) $said);
});

T::test('neverHold: the address is the one the hold already uses, with proxy hops', static function () use ($neverHoldCases): void {
    $c = $neverHoldCases();
    $run = static function (XDefend $g, string $url, string $xff): int {
        [$ip] = Globals::ipAndSource($g, null, '10.0.0.1', $xff);
        $d = $g->decide(['method' => 'GET', 'url' => $url, 'headers' => [], 'ip' => $ip]);
        return $d['respond']['status'] ?? 200;
    };
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'proxyHops' => 1, 'rateLimit' => $c['rateLimit'], 'neverHold' => ['203.0.113.10']]);
    for ($i = 0; $i < 3; $i++) {
        T::eq(403, $run($g, '/.env', '198.51.100.1, 203.0.113.10'), "listed match $i");
    }
    T::eq(200, $run($g, '/', '198.51.100.1, 203.0.113.10'), 'listed ordinary');
    $other = XDefend::create(['mode' => 'block', 'hints' => false, 'proxyHops' => 1, 'rateLimit' => $c['rateLimit'], 'neverHold' => ['203.0.113.10']]);
    $spoof = '203.0.113.10, 198.51.100.9';
    T::eq(403, $run($other, '/.env', $spoof), 'spoof match 1');
    T::eq(403, $run($other, '/.env', $spoof), 'spoof match 2');
    T::eq(429, $run($other, '/', $spoof), 'spoof hold');
});
