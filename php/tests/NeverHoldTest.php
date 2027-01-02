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
            if (isset($st['expect']['sources'])) {
                $src = $g->sources();
                T::eq($st['expect']['sources']['counting'], $src['counting'], $s['id'] . " step $i counting");
                T::eq($st['expect']['sources']['held'], $src['held'], $s['id'] . " step $i held");
            }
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

T::test('neverHold: Globals::guard stops on a wrong entry', static function (): void {
    Globals::resetForTests();
    unset($_SERVER[Globals::DECISION_KEY]);
    $said = null;
    try {
        Globals::guard(['mode' => 'block', 'neverHold' => ['not-an-ip']], false);
    } catch (\InvalidArgumentException $e) {
        $said = $e->getMessage();
    }
    T::ok(is_string($said) && str_contains($said, 'neverHold'), 'Globals::guard said ' . var_export($said, true));
});

T::test('neverHold: the event mark uses the same address as the hold', static function () use ($neverHoldCases): void {
    $c = $neverHoldCases();
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'rateLimit' => $c['rateLimit'], 'neverHold' => ['8.8.8.8'],
        'onEvent' => static function (array $e) use (&$events): void {
            $events[] = $e;
        }]);
    // proxyHops 0 and no ipOf: the hold uses a public peer, even when info.ip is a forwarded address
    $info = ['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '1.1.1.1', 'peer' => '8.8.8.8'];
    $d = $g->decide($info);
    T::eq(403, $d['respond']['status'] ?? null, 'match');
    $ev = null;
    foreach ($events as $e) {
        if (($e['type'] ?? null) === 'rule_match') {
            $ev = $e;
            break;
        }
    }
    T::ok($ev !== null, 'the match is still reported');
    T::eq(true, !empty($ev['neverHold']), 'peer is listed, so the mark is on');
    $d2 = $g->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '1.1.1.1', 'peer' => '8.8.8.8']);
    T::eq(null, $d2['respond'], 'listed peer is not held');

    $events = [];
    $other = XDefend::create(['mode' => 'block', 'hints' => false, 'rateLimit' => $c['rateLimit'], 'neverHold' => ['1.1.1.1'],
        'onEvent' => static function (array $e) use (&$events): void {
            $events[] = $e;
        }]);
    $other->decide($info);
    $ev = null;
    foreach ($events as $e) {
        if (($e['type'] ?? null) === 'rule_match') {
            $ev = $e;
            break;
        }
    }
    T::ok($ev !== null, 'the other match is still reported');
    T::eq(false, !empty($ev['neverHold']), 'forwarded ip is not the hold address, so no mark');
});

T::test('neverHold: a listed match is stored in the shared counters', static function () use ($neverHoldCases): void {
    $c = $neverHoldCases();
    $dir = sys_get_temp_dir() . '/xdefend-neverhold-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $opts = ['mode' => 'block', 'hints' => false, 'rateLimit' => $c['rateLimit'], 'neverHold' => ['8.8.8.8'],
        'sharedState' => ['backend' => 'file', 'dir' => $dir, 'namespace' => 'nh']];
    $g = XDefend::create($opts);
    $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '8.8.8.8']);
    $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '8.8.8.8']);
    $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '8.8.8.8']);
    $other = XDefend::create($opts);
    $other->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '8.8.8.8']);
    $src = $other->sources();
    foreach (glob($dir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($dir);
    T::eq(1, $src['counting'], 'stored counting includes the listed address');
    T::eq(0, $src['held'], 'stored listed address is not held');
    $d = $other->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '8.8.8.8']);
    T::eq(null, $d['respond'], 'listed ordinary still goes through after stored matches over the limit');
});
