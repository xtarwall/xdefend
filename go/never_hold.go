package xdefend

// NeverHold: addresses and ranges that are never given the 429 hold. Parsed once at start; a wrong entry panics.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const neverHoldMax = 256

var neverHoldPrefRe = regexp.MustCompile(`^(?:0|[1-9]\d{0,2})$`)

type neverHoldRange struct {
	fam   int
	net4  uint32
	mask4 uint32
	net6  [16]byte
	mask6 [16]byte
}

// dotted IPv4 as a 32-bit number. Octets are 0-255; compared as a number, never as text.
func neverHoldV4(s string) (uint32, bool) {
	if !v4Re.MatchString(s) {
		return 0, false
	}
	var n uint32
	for _, p := range strings.Split(s, ".") {
		v, err := strconv.Atoi(p)
		if err != nil || v > 255 || (len(p) > 1 && p[0] == '0') {
			return 0, false
		}
		n = n<<8 | uint32(v)
	}
	return n, true
}

func neverHoldTailOK(s string) bool {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return true
	}
	tail := s[i+1:]
	if !strings.Contains(tail, ".") {
		return true
	}
	_, ok := neverHoldV4(tail)
	return ok
}

func neverHoldV6(groups []int) [16]byte {
	var n [16]byte
	for i, g := range groups {
		n[i*2] = byte(g >> 8)
		n[i*2+1] = byte(g)
	}
	return n
}

func neverHoldMappedV4(groups []int) (uint32, bool) {
	if len(groups) != 8 {
		return 0, false
	}
	for i := 0; i < 5; i++ {
		if groups[i] != 0 {
			return 0, false
		}
	}
	if groups[5] != 0xffff {
		return 0, false
	}
	return uint32(groups[6])<<16 | uint32(groups[7]), true
}

// the request address as a number: IPv4, IPv4-mapped IPv6 as that IPv4, else IPv6. Same address the hold uses.
func neverHoldAddr(ip string) (fam int, n4 uint32, n6 [16]byte, ok bool) {
	if !ipRe.MatchString(ip) {
		return 0, 0, n6, false
	}
	s := strings.ToLower(ip)
	if !strings.Contains(s, ":") {
		n, good := neverHoldV4(s)
		return 4, n, n6, good
	}
	if !neverHoldTailOK(s) {
		return 0, 0, n6, false
	}
	if m := mappedRe.FindStringSubmatch(s); m != nil {
		n, good := neverHoldV4(m[1])
		return 4, n, n6, good
	}
	g := parseV6(s)
	if g == nil {
		return 0, 0, n6, false
	}
	if v4, mapped := neverHoldMappedV4(g); mapped {
		return 4, v4, n6, true
	}
	return 6, 0, neverHoldV6(g), true
}

func neverHoldMask4(prefix int) uint32 {
	if prefix == 0 {
		return 0
	}
	return ^uint32(0) << (32 - prefix)
}

func neverHoldMask6(prefix int) [16]byte {
	var m [16]byte
	for i := 0; i < 16; i++ {
		bits := prefix - i*8
		if bits >= 8 {
			m[i] = 0xff
		} else if bits > 0 {
			m[i] = byte(0xff << (8 - bits))
		}
	}
	return m
}

func neverHoldAnd6(a, mask [16]byte) [16]byte {
	var out [16]byte
	for i := 0; i < 16; i++ {
		out[i] = a[i] & mask[i]
	}
	return out
}

func neverHoldFail(msg string) {
	panic("xdefend: " + msg)
}

// parseNeverHold: at most 256 IPv4 / IPv6 addresses or CIDR ranges. A wrong entry stops the app.
func parseNeverHold(list []string) []neverHoldRange {
	if list == nil {
		return nil
	}
	if len(list) > neverHoldMax {
		neverHoldFail(fmt.Sprintf("NeverHold takes at most %d entries", neverHoldMax))
	}
	out := make([]neverHoldRange, 0, len(list))
	for _, raw := range list {
		if raw == "" {
			neverHoldFail(fmt.Sprintf("NeverHold entry %q is not an IPv4 or IPv6 address or CIDR range", raw))
		}
		slash := strings.IndexByte(raw, '/')
		addr, pref := raw, ""
		hasPref := slash >= 0
		if hasPref {
			addr, pref = raw[:slash], raw[slash+1:]
			if pref == "" || strings.IndexByte(pref, '/') >= 0 || !neverHoldPrefRe.MatchString(pref) {
				neverHoldFail(fmt.Sprintf("NeverHold entry %q is not an IPv4 or IPv6 address or CIDR range", raw))
			}
		}
		fam, n4, n6, mapped, ok := 0, uint32(0), [16]byte{}, false, false
		if ipRe.MatchString(addr) {
			s := strings.ToLower(addr)
			if !strings.Contains(s, ":") {
				if n, good := neverHoldV4(s); good {
					fam, n4, ok = 4, n, true
				}
			} else if !neverHoldTailOK(s) {
				ok = false
			} else if m := mappedRe.FindStringSubmatch(s); m != nil {
				if n, good := neverHoldV4(m[1]); good {
					fam, n4, mapped, ok = 4, n, true, true
				}
			} else if g := parseV6(s); g != nil {
				if v4, isMapped := neverHoldMappedV4(g); isMapped {
					fam, n4, mapped, ok = 4, v4, true, true
				} else {
					fam, n6, ok = 6, neverHoldV6(g), true
				}
			}
		}
		if !ok {
			neverHoldFail(fmt.Sprintf("NeverHold entry %q is not an IPv4 or IPv6 address or CIDR range", raw))
		}
		if fam == 4 {
			prefix := 32
			if hasPref {
				prefix, _ = strconv.Atoi(pref)
				if mapped {
					if prefix > 128 || prefix < 96 {
						neverHoldFail(fmt.Sprintf("NeverHold entry %q is not an IPv4 or IPv6 address or CIDR range", raw))
					}
					prefix -= 96
				} else if prefix > 32 {
					neverHoldFail(fmt.Sprintf("NeverHold entry %q is not an IPv4 or IPv6 address or CIDR range", raw))
				}
			}
			if prefix < 8 {
				neverHoldFail(fmt.Sprintf("NeverHold range %q is wider than /8 (IPv4) or /32 (IPv6)", raw))
			}
			mask := neverHoldMask4(prefix)
			out = append(out, neverHoldRange{fam: 4, net4: n4 & mask, mask4: mask})
		} else {
			prefix := 128
			if hasPref {
				prefix, _ = strconv.Atoi(pref)
			}
			if prefix > 128 {
				neverHoldFail(fmt.Sprintf("NeverHold entry %q is not an IPv4 or IPv6 address or CIDR range", raw))
			}
			if prefix < 32 {
				neverHoldFail(fmt.Sprintf("NeverHold range %q is wider than /8 (IPv4) or /32 (IPv6)", raw))
			}
			mask := neverHoldMask6(prefix)
			out = append(out, neverHoldRange{fam: 6, net6: neverHoldAnd6(n6, mask), mask6: mask})
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func inNeverHold(ranges []neverHoldRange, ip string) bool {
	if len(ranges) == 0 {
		return false
	}
	fam, n4, n6, ok := neverHoldAddr(ip)
	if !ok {
		return false
	}
	for _, r := range ranges {
		if r.fam != fam {
			continue
		}
		if fam == 4 {
			if n4&r.mask4 == r.net4 {
				return true
			}
		} else if neverHoldAnd6(n6, r.mask6) == r.net6 {
			return true
		}
	}
	return false
}
