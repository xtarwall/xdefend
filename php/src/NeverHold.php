<?php

declare(strict_types=1);

namespace XDefend;

/** neverHold: addresses and ranges that are never given the 429 hold. Parsed once at start; a wrong entry throws. */
final class NeverHold
{
    public const MAX = 256;

    /** @return list<array{fam:int,net4?:int,mask4?:int,net6?:string,mask6?:string}>|null */
    public static function parse($list): ?array
    {
        if ($list === null) {
            return null;
        }
        if (!is_array($list) || !array_is_list($list)) {
            throw new \InvalidArgumentException('live guard: neverHold must be an array of IPv4 or IPv6 addresses or CIDR ranges');
        }
        if (count($list) > self::MAX) {
            throw new \InvalidArgumentException('live guard: neverHold takes at most ' . self::MAX . ' entries');
        }
        $out = [];
        foreach ($list as $raw) {
            if (!is_string($raw) || $raw === '') {
                throw new \InvalidArgumentException('live guard: neverHold entry ' . json_encode($raw) . ' is not an IPv4 or IPv6 address or CIDR range');
            }
            $slash = strpos($raw, '/');
            $addr = $slash === false ? $raw : substr($raw, 0, $slash);
            $pref = $slash === false ? null : substr($raw, $slash + 1);
            if ($slash !== false && ($pref === '' || strpos($raw, '/', $slash + 1) !== false || !preg_match('/^(?:0|[1-9]\d{0,2})$/D', $pref))) {
                throw new \InvalidArgumentException('live guard: neverHold entry ' . json_encode($raw) . ' is not an IPv4 or IPv6 address or CIDR range');
            }
            $a = self::parseEntry($addr);
            if ($a === null) {
                throw new \InvalidArgumentException('live guard: neverHold entry ' . json_encode($raw) . ' is not an IPv4 or IPv6 address or CIDR range');
            }
            if ($a['fam'] === 4) {
                $prefix = $pref === null ? 32 : (int) $pref;
                if (!empty($a['mapped']) && $pref !== null) {
                    if ($prefix > 128 || $prefix < 96) {
                        throw new \InvalidArgumentException('live guard: neverHold entry ' . json_encode($raw) . ' is not an IPv4 or IPv6 address or CIDR range');
                    }
                    $prefix -= 96;
                } elseif ($prefix > 32) {
                    throw new \InvalidArgumentException('live guard: neverHold entry ' . json_encode($raw) . ' is not an IPv4 or IPv6 address or CIDR range');
                }
                if ($prefix < 8) {
                    throw new \InvalidArgumentException('live guard: neverHold range ' . json_encode($raw) . ' is wider than /8 (IPv4) or /32 (IPv6)');
                }
                $mask = self::mask4($prefix);
                $out[] = ['fam' => 4, 'net4' => $a['n4'] & $mask, 'mask4' => $mask];
            } else {
                $prefix = $pref === null ? 128 : (int) $pref;
                if ($prefix > 128) {
                    throw new \InvalidArgumentException('live guard: neverHold entry ' . json_encode($raw) . ' is not an IPv4 or IPv6 address or CIDR range');
                }
                if ($prefix < 32) {
                    throw new \InvalidArgumentException('live guard: neverHold range ' . json_encode($raw) . ' is wider than /8 (IPv4) or /32 (IPv6)');
                }
                $mask = self::mask6($prefix);
                $out[] = ['fam' => 6, 'net6' => $a['n6'] & $mask, 'mask6' => $mask];
            }
        }
        return $out === [] ? null : $out;
    }

    public static function contains(?array $ranges, $ip): bool
    {
        if ($ranges === null || $ranges === []) {
            return false;
        }
        $a = self::addr($ip);
        if ($a === null) {
            return false;
        }
        foreach ($ranges as $r) {
            if ($r['fam'] !== $a['fam']) {
                continue;
            }
            if ($a['fam'] === 4) {
                if (($a['n4'] & $r['mask4']) === $r['net4']) {
                    return true;
                }
            } elseif (($a['n6'] & $r['mask6']) === $r['net6']) {
                return true;
            }
        }
        return false;
    }

    /** @return array{fam:int,n4?:int,n6?:string,mapped?:bool}|null */
    private static function parseEntry(string $addr): ?array
    {
        if (!preg_match('/^[0-9a-fA-F:.]{2,45}$/D', $addr)) {
            return null;
        }
        $s = strtolower($addr);
        if (strpos($s, ':') === false) {
            $n = self::v4($s);
            return $n < 0 ? null : ['fam' => 4, 'n4' => $n];
        }
        if (preg_match('/:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$/D', $s, $tail) && self::v4($tail[1]) < 0) {
            return null;
        }
        if (preg_match('/^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$/D', $s, $m)) {
            $n = self::v4($m[1]);
            return $n < 0 ? null : ['fam' => 4, 'n4' => $n, 'mapped' => true];
        }
        $g = Rules::parseV6($s);
        if ($g === null) {
            return null;
        }
        $v4 = self::mappedV4($g);
        if ($v4 >= 0) {
            return ['fam' => 4, 'n4' => $v4, 'mapped' => true];
        }
        return ['fam' => 6, 'n6' => self::v6($g)];
    }

    /** the request address as a number: IPv4, IPv4-mapped IPv6 as that IPv4, else IPv6. Same address the hold uses. */
    private static function addr($ip): ?array
    {
        return is_string($ip) ? self::parseEntry($ip) : null;
    }

    /** dotted IPv4 as a 32-bit number, or -1. Octets are 0-255; compared as a number, never as text. */
    private static function v4(string $s): int
    {
        if (!preg_match('/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/D', $s, $m)) {
            return -1;
        }
        $o = [(int) $m[1], (int) $m[2], (int) $m[3], (int) $m[4]];
        foreach ($o as $i => $x) {
            if ($x > 255 || (strlen($m[$i + 1]) > 1 && $m[$i + 1][0] === '0')) {
                return -1;
            }
        }
        return (($o[0] << 24) | ($o[1] << 16) | ($o[2] << 8) | $o[3]) & 0xFFFFFFFF;
    }

    /** @param list<int> $groups */
    private static function v6(array $groups): string
    {
        $b = '';
        foreach ($groups as $g) {
            $b .= chr(($g >> 8) & 0xFF) . chr($g & 0xFF);
        }
        return $b;
    }

    /** @param list<int> $groups */
    private static function mappedV4(array $groups): int
    {
        for ($i = 0; $i < 5; $i++) {
            if ($groups[$i] !== 0) {
                return -1;
            }
        }
        if ($groups[5] !== 0xFFFF) {
            return -1;
        }
        return (($groups[6] << 16) | $groups[7]) & 0xFFFFFFFF;
    }

    private static function mask4(int $prefix): int
    {
        return $prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF);
    }

    private static function mask6(int $prefix): string
    {
        $b = '';
        for ($i = 0; $i < 16; $i++) {
            $bits = $prefix - $i * 8;
            $b .= chr($bits >= 8 ? 0xFF : ($bits > 0 ? (0xFF << (8 - $bits)) & 0xFF : 0));
        }
        return $b;
    }
}
