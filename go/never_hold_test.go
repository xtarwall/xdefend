package xdefend

// NeverHold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type neverHoldFile struct {
	RateLimit struct {
		Matches, PerSeconds, HoldSeconds float64
	}
	Sequences []struct {
		ID         string
		NeverHold  []string
		MaxSources int
		Steps      []struct {
			At      float64
			Request confRequest
			Expect  struct {
				Respond *confRespond `json:"respond"`
				Rule    *string      `json:"rule"`
				Sources *struct {
					Counting int `json:"counting"`
					Held     int `json:"held"`
				} `json:"sources"`
				IsHeld *bool `json:"isHeld"`
			}
		}
	}
	Reports []struct {
		ID        string
		NeverHold []string
		Request   confRequest
		Expect    struct {
			Type, RuleID string
			NeverHold    bool
		}
	}
	Refused []struct {
		NeverHold json.RawMessage
	}
}

func loadNeverHold(t *testing.T) neverHoldFile {
	t.Helper()
	var f neverHoldFile
	if err := json.Unmarshal(repoFile(t, "conformance/never-hold-cases.json"), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func neverHoldRL(f neverHoldFile) *RateLimit {
	return &RateLimit{Matches: Num(f.RateLimit.Matches), PerSeconds: Num(f.RateLimit.PerSeconds), HoldSeconds: Num(f.RateLimit.HoldSeconds)}
}

func neverHoldInfo(r confRequest) Info {
	ip := ""
	if r.IP != nil {
		ip = *r.IP
	}
	h := http.Header{}
	for k, v := range r.Headers {
		h.Set(k, v)
	}
	return Info{Method: r.Method, URL: r.URL, Headers: h, IP: ip}
}

func TestNeverHoldSequences(t *testing.T) {
	f := loadNeverHold(t)
	for _, s := range f.Sequences {
		s := s
		t.Run(s.ID, func(t *testing.T) {
			now := 0.0
			g := New(Options{Mode: Block, Hints: Bool(false), RateLimit: neverHoldRL(f), NeverHold: s.NeverHold, MaxSources: s.MaxSources, Now: func() float64 { return now }})
			for i, st := range s.Steps {
				now = st.At
				d := g.Decide(neverHoldInfo(st.Request))
				if (d.Respond == nil) != (st.Expect.Respond == nil) {
					t.Fatalf("step %d respond: got %+v want %+v", i, d.Respond, st.Expect.Respond)
				}
				if d.Respond != nil && (d.Respond.Status != st.Expect.Respond.Status || d.Respond.Text != st.Expect.Respond.Text) {
					t.Fatalf("step %d respond: got %+v want %+v", i, d.Respond, st.Expect.Respond)
				}
				if d.Respond != nil && st.Expect.Respond.Headers != nil {
					for k, v := range st.Expect.Respond.Headers {
						if d.Respond.Headers[k] != v {
							t.Fatalf("step %d header %s: got %q want %q", i, k, d.Respond.Headers[k], v)
						}
					}
				}
				wantRule := ""
				if st.Expect.Rule != nil {
					wantRule = *st.Expect.Rule
				}
				if d.Rule != wantRule {
					t.Fatalf("step %d rule: got %q want %q", i, d.Rule, wantRule)
				}
				if st.Expect.Sources != nil {
					src := g.Sources()
					if src.Counting != st.Expect.Sources.Counting || src.Held != st.Expect.Sources.Held {
						t.Fatalf("step %d sources: counting %d held %d want counting %d held %d", i, src.Counting, src.Held, st.Expect.Sources.Counting, st.Expect.Sources.Held)
					}
				}
				if st.Expect.IsHeld != nil {
					ip := ""
					if st.Request.IP != nil {
						ip = *st.Request.IP
					}
					if g.IsHeld(ip) != *st.Expect.IsHeld {
						t.Fatalf("step %d isHeld: got %v want %v", i, g.IsHeld(ip), *st.Expect.IsHeld)
					}
				}
			}
		})
	}
}

func TestNeverHoldReports(t *testing.T) {
	f := loadNeverHold(t)
	for _, r := range f.Reports {
		r := r
		t.Run(r.ID, func(t *testing.T) {
			var events []Event
			g := New(Options{Mode: Block, Hints: Bool(false), RateLimit: neverHoldRL(f), NeverHold: r.NeverHold, OnEvent: func(e Event) { events = append(events, e) }})
			d := g.Decide(neverHoldInfo(r.Request))
			if d.Respond == nil || d.Respond.Status != 403 {
				t.Fatalf("respond %+v", d.Respond)
			}
			var ev *Event
			for i := range events {
				if events[i].Type == "rule_match" {
					ev = &events[i]
					break
				}
			}
			if ev == nil {
				t.Fatal("the match is still reported")
			}
			if ev.RuleID != r.Expect.RuleID {
				t.Fatalf("ruleId %q want %q", ev.RuleID, r.Expect.RuleID)
			}
			if ev.NeverHold != r.Expect.NeverHold {
				t.Fatalf("neverHold %v want %v", ev.NeverHold, r.Expect.NeverHold)
			}
		})
	}
}

func TestNeverHoldWrongEntryStopsAtStart(t *testing.T) {
	f := loadNeverHold(t)
	for _, c := range f.Refused {
		var list []string
		if err := json.Unmarshal(c.NeverHold, &list); err != nil {
			continue // a bare string is not a []string: the type already refuses it
		}
		func() {
			defer func() {
				e := recover()
				if e == nil || !strings.Contains(fmt.Sprint(e), "NeverHold") {
					t.Errorf("%s: New said %v", c.NeverHold, e)
				}
			}()
			New(Options{NeverHold: list})
		}()
	}
	New(Options{NeverHold: []string{}})
	New(Options{})
}

func TestNeverHoldAtMost256(t *testing.T) {
	many := make([]string, 256)
	for i := 0; i < 256; i++ {
		many[i] = fmt.Sprintf("192.0.2.%d", i%256)
	}
	New(Options{NeverHold: many})
	defer func() {
		e := recover()
		if e == nil || !strings.Contains(fmt.Sprint(e), "at most 256") {
			t.Fatalf("New said %v", e)
		}
	}()
	New(Options{NeverHold: append(append([]string{}, many...), "192.0.3.1")})
}

func TestNeverHoldProxyHops(t *testing.T) {
	f := loadNeverHold(t)
	run := func(g *Guard, path, xff string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "10.0.0.1:5555"
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).ServeHTTP(w, r)
		return w.Code
	}
	g := New(Options{Mode: Block, Hints: Bool(false), ProxyHops: 1, RateLimit: neverHoldRL(f), NeverHold: []string{"203.0.113.10"}})
	for i := 0; i < 3; i++ {
		if got := run(g, "/.env", "198.51.100.1, 203.0.113.10"); got != 403 {
			t.Fatalf("listed match %d: %d", i, got)
		}
	}
	if got := run(g, "/", "198.51.100.1, 203.0.113.10"); got != 200 {
		t.Fatalf("listed ordinary: %d", got)
	}
	// a caller-written left-most entry is never the address: the right-most hop is 198.51.100.9, which is not listed
	other := New(Options{Mode: Block, Hints: Bool(false), ProxyHops: 1, RateLimit: neverHoldRL(f), NeverHold: []string{"203.0.113.10"}})
	spoof := "203.0.113.10, 198.51.100.9"
	if run(other, "/.env", spoof) != 403 || run(other, "/.env", spoof) != 403 {
		t.Fatal("spoof matches")
	}
	if got := run(other, "/", spoof); got != 429 {
		t.Fatalf("spoof hold: %d", got)
	}
}
