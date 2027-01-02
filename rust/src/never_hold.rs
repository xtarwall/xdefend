//! never_hold: addresses and ranges that are never given the 429 hold. Parsed once at start; a wrong entry panics.

use crate::host::parse_v6;
use crate::spec::pat;

pub(crate) const NEVER_HOLD_MAX: usize = 256;

#[derive(Clone, Debug)]
pub(crate) struct Range {
    fam: u8,
    net4: u32,
    mask4: u32,
    net6: u128,
    mask6: u128,
}

fn fail(msg: &str) -> ! {
    panic!("live guard: {msg}");
}

fn pref_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 3 {
        return false;
    }
    if s == "0" {
        return true;
    }
    let b = s.as_bytes();
    (b'1'..=b'9').contains(&b[0]) && b.iter().all(|c| c.is_ascii_digit())
}

/// dotted IPv4 as a 32-bit number. Octets are 0-255; compared as a number, never as text.
fn v4(s: &str) -> Option<u32> {
    if !pat().v4_re.is_match(s) {
        return None;
    }
    let mut n = 0u32;
    for p in s.split('.') {
        let v: u32 = p.parse().ok()?;
        if v > 255 || (p.len() > 1 && p.as_bytes()[0] == b'0') {
            return None;
        }
        n = (n << 8) | v;
    }
    Some(n)
}

fn tail_ok(s: &str) -> bool {
    let Some(i) = s.rfind(':') else {
        return true;
    };
    let tail = &s[i + 1..];
    !tail.contains('.') || v4(tail).is_some()
}

fn v6(groups: [i64; 8]) -> u128 {
    let mut n = 0u128;
    for g in groups {
        n = (n << 16) | (g as u128);
    }
    n
}

fn mapped_v4(groups: [i64; 8]) -> Option<u32> {
    if groups[..5].iter().any(|&g| g != 0) || groups[5] != 0xffff {
        return None;
    }
    Some(((groups[6] as u32) << 16) | (groups[7] as u32))
}

/// the request address as a number: IPv4, IPv4-mapped IPv6 as that IPv4, else IPv6. Same address the hold uses.
fn addr(ip: &str) -> Option<(u8, u32, u128)> {
    if !pat().ip_re.is_match(ip) {
        return None;
    }
    let s = ip.to_ascii_lowercase();
    if !s.contains(':') {
        return v4(&s).map(|n| (4, n, 0));
    }
    if !tail_ok(&s) {
        return None;
    }
    if let Some(m) = pat().mapped_re.captures(&s) {
        return v4(m.get(1)?.as_str()).map(|n| (4, n, 0));
    }
    let g = parse_v6(&s)?;
    if let Some(n) = mapped_v4(g) {
        return Some((4, n, 0));
    }
    Some((6, 0, v6(g)))
}

fn mask4(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn mask6(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// parse never_hold at start: at most 256 IPv4 / IPv6 addresses or CIDR ranges. A wrong entry stops the app.
pub(crate) fn parse(list: &[String]) -> Vec<Range> {
    if list.len() > NEVER_HOLD_MAX {
        fail(&format!("never_hold takes at most {NEVER_HOLD_MAX} entries"));
    }
    let mut out = Vec::with_capacity(list.len());
    for raw in list {
        if raw.is_empty() {
            fail(&format!("never_hold entry {raw:?} is not an IPv4 or IPv6 address or CIDR range"));
        }
        let slash = raw.find('/');
        let (addr_s, pref, has_pref) = match slash {
            Some(i) => {
                let pref = &raw[i + 1..];
                if pref.is_empty() || pref.contains('/') || !pref_ok(pref) {
                    fail(&format!("never_hold entry {raw:?} is not an IPv4 or IPv6 address or CIDR range"));
                }
                (&raw[..i], pref, true)
            }
            None => (raw.as_str(), "", false),
        };
        let mut fam = 0u8;
        let mut n4 = 0u32;
        let mut n6 = 0u128;
        let mut mapped = false;
        let mut ok = false;
        if pat().ip_re.is_match(addr_s) {
            let s = addr_s.to_ascii_lowercase();
            if !s.contains(':') {
                if let Some(n) = v4(&s) {
                    fam = 4;
                    n4 = n;
                    ok = true;
                }
            } else if !tail_ok(&s) {
                ok = false;
            } else if let Some(m) = pat().mapped_re.captures(&s) {
                if let Some(n) = v4(m.get(1).map(|x| x.as_str()).unwrap_or("")) {
                    fam = 4;
                    n4 = n;
                    mapped = true;
                    ok = true;
                }
            } else if let Some(g) = parse_v6(&s) {
                if let Some(n) = mapped_v4(g) {
                    fam = 4;
                    n4 = n;
                    mapped = true;
                    ok = true;
                } else {
                    fam = 6;
                    n6 = v6(g);
                    ok = true;
                }
            }
        }
        if !ok {
            fail(&format!("never_hold entry {raw:?} is not an IPv4 or IPv6 address or CIDR range"));
        }
        if fam == 4 {
            let mut prefix = 32u32;
            if has_pref {
                prefix = pref.parse().unwrap_or(999);
                if mapped {
                    if prefix > 128 || prefix < 96 {
                        fail(&format!("never_hold entry {raw:?} is not an IPv4 or IPv6 address or CIDR range"));
                    }
                    prefix -= 96;
                } else if prefix > 32 {
                    fail(&format!("never_hold entry {raw:?} is not an IPv4 or IPv6 address or CIDR range"));
                }
            }
            if prefix < 8 {
                fail(&format!("never_hold range {raw:?} is wider than /8 (IPv4) or /32 (IPv6)"));
            }
            let mask = mask4(prefix);
            out.push(Range { fam: 4, net4: n4 & mask, mask4: mask, net6: 0, mask6: 0 });
        } else {
            let mut prefix = 128u32;
            if has_pref {
                prefix = pref.parse().unwrap_or(999);
            }
            if prefix > 128 {
                fail(&format!("never_hold entry {raw:?} is not an IPv4 or IPv6 address or CIDR range"));
            }
            if prefix < 32 {
                fail(&format!("never_hold range {raw:?} is wider than /8 (IPv4) or /32 (IPv6)"));
            }
            let mask = mask6(prefix);
            out.push(Range { fam: 6, net4: 0, mask4: 0, net6: n6 & mask, mask6: mask });
        }
    }
    out
}

pub(crate) fn contains(ranges: &[Range], ip: &str) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let Some((fam, n4, n6)) = addr(ip) else {
        return false;
    };
    for r in ranges {
        if r.fam != fam {
            continue;
        }
        if fam == 4 {
            if n4 & r.mask4 == r.net4 {
                return true;
            }
        } else if n6 & r.mask6 == r.net6 {
            return true;
        }
    }
    false
}
