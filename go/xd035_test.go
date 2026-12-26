package xdefend

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// XD035 1: a slam also reads the RAW path with ';params' cut before decoding (raw and encoded ';'), as the JVM does.
func TestXD035SlamReadsRawParamsPath(t *testing.T) {
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "GET"}}})
	for _, u := range []string{"/admin;%2Fx", "/admin%3B%2Fx", "/admin%3b%2Fx", "/admin%253B%2Fx", "/admin;jsessionid=1", "http://h.example/admin;%2Fx?q=1"} {
		if d := g.Decide(Info{Method: "GET", URL: u, IP: "203.0.113.40"}); d.Respond == nil || d.Respond.Status != 403 {
			t.Errorf("%s: %+v, want 403", u, d)
		}
	}
	for _, u := range []string{"/admin%2Fx", "/adminx", "/other;%2Fadmin", "/x;y/admin%2Fz"} {
		if d := g.Decide(Info{Method: "GET", URL: u, IP: "203.0.113.41"}); d.Respond != nil {
			t.Errorf("%s: %+v, want a pass", u, d)
		}
	}
}

// XD035B: a second raw reading cuts each raw segment at a literal ';' only, then decodes once (R2 keeps a decoded ';').
func TestXD035BSlamLiteralReading(t *testing.T) {
	for u, want := range map[string]string{"/api/x/..%3B/../../admin;%2Fx": "/api/x/..;/../../admin", "/a%3Bb%2F..%2Fadmin;%2Fx?q=1": "/a;b/../admin"} {
		if got, ok := slamLiteralReading(u); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", u, got, ok, want)
		}
	}
	if _, ok := slamLiteralReading("/admin%3B%2Fx"); ok {
		t.Error("no literal ';': no reading")
	}
	for _, c := range [][2]string{{"/api/admin", "/api/x/..%3B/../../admin;%2Fx"}, {"/admin", "/a%3Bb%2F..%2Fadmin;%2Fx"}} {
		rep := &fakeReporter{}
		g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
		rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": c[0], "method": "GET"}}})
		if d := g.Decide(Info{Method: "GET", URL: c[1], IP: "203.0.113.43"}); d.Respond == nil || d.Respond.Status != 403 {
			t.Errorf("%s vs %s: %+v, want 403", c[1], c[0], d)
		}
	}
}

// XD035 2: reportPath cuts each raw segment at a raw or encoded ';' before decoding.
func TestXD035ReportPath(t *testing.T) {
	for _, u := range []string{"/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/a%3btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env?x=1",
		"https://h.example/a;jsessionid=S3CR3T/.env#f"} {
		if p := reportPath(u); p != "/a/.env" {
			t.Errorf("%s: %q", u, p)
		}
	}
	if reportPath("") != "/" || reportPath("/caf%C3%A9/x") != "/caf/x" {
		t.Errorf("edge cases: %q %q", reportPath(""), reportPath("/caf%C3%A9/x"))
	}
}

// XD035 2: Reporter events and trap events carry the raw-target path with ';params' cut; OnEvent keeps the decoded path.
func TestXD035ReportedPathsDropParams(t *testing.T) {
	rep := &fakeReporter{}
	var local []string
	var mu sync.Mutex
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false),
		OnEvent: func(e Event) { mu.Lock(); local = append(local, e.Path); mu.Unlock() }})
	for i, u := range []string{"/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env?x=1"} {
		g.Decide(Info{Method: "GET", URL: u, IP: "203.0.113.5" + string(rune('0'+i))})
	}
	rep.mu.Lock()
	infos := append([]ReportInfo{}, rep.infos...)
	rep.mu.Unlock()
	if len(infos) == 0 {
		t.Fatal("no events reported")
	}
	for _, ri := range infos {
		if ri.Path != "/a/.env" {
			t.Errorf("reported path %q", ri.Path)
		}
	}
	mu.Lock()
	keeps := false
	for _, p := range local {
		keeps = keeps || strings.Contains(p, "S3CR3T")
	}
	mu.Unlock()
	if !keeps {
		t.Errorf("OnEvent should keep the decoded request path: %v", local)
	}
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "GET"}}})
	g.Decide(Info{Method: "GET", URL: "/admin;s=S3CR3T%2Fx", IP: "203.0.113.60"})
	if tr := rep.lastTrap(); tr.Path != "/admin" {
		t.Errorf("trap path %q", tr.Path)
	}
}

// XD035 3: an opaque binary plain body (a declared binary type that sniffs as neither JSON nor text) is unread under a
// slammed body rule (403), as the JVM does; without the slam it passes (never inspected, never size-limited).
func TestXD035OpaquePlainBodyUnreadUnderSlam(t *testing.T) {
	body := "\x00\x01\x02 {\"amount\":-5}"
	for _, slam := range []bool{true, false} {
		for _, strict := range []bool{false, true} {
			rep := &fakeReporter{}
			g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), StrictUploads: strict})
			if slam {
				rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": "money.negative-amount", "method": "POST"}}})
			}
			h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
			r := httptest.NewRequest("POST", "/pay", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/octet-stream")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			want := 200
			if slam {
				want = 403
			}
			if w.Code != want {
				t.Errorf("slam %v strict %v: %d, want %d", slam, strict, w.Code, want)
			}
		}
	}
}

// XD035C: an outer handler that already parsed the multipart form leaves r.Body spent; a declared body that gives the
// guard no bytes was never scanned, so a slammed body rule refuses it (no slam: unchanged).
func TestXD035CConsumedMultipartUnreadUnderSlammedBodyRule(t *testing.T) {
	mp := func(amount string) string {
		return "--xb\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n" + amount + "\r\n--xb--\r\n"
	}
	for _, c := range []struct {
		slam, preParse bool
		amount         string
		want           int
	}{
		{true, false, "-5", 403}, {true, false, "5", 200}, {true, true, "-5", 403}, {true, true, "5", 403},
		{false, true, "-5", 200}, {false, false, "-5", 200},
	} {
		rep := &fakeReporter{}
		g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
		if c.slam {
			rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": "money.negative-amount", "method": "POST"}}})
		}
		var inner http.Handler = g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
		h := inner
		if c.preParse {
			h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseMultipartForm(1 << 20)
				inner.ServeHTTP(w, r)
			})
		}
		r := httptest.NewRequest("POST", "/pay", strings.NewReader(mp(c.amount)))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=xb")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("slam %v preParse %v amount %s: %d, want %d", c.slam, c.preParse, c.amount, w.Code, c.want)
		}
	}
	// an outer handler drained the body (io.ReadAll) of an unknown-length request (HTTP/2, ContentLength -1), multipart
	// or JSON: a declared body that gave no bytes is unread under the slam, unchanged without it
	for _, ct := range []string{"multipart/form-data; boundary=xb", "application/json"} {
		for _, slam := range []bool{true, false} {
			rep := &fakeReporter{}
			g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
			if slam {
				rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": "money.negative-amount", "method": "POST"}}})
			}
			inner := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				inner.ServeHTTP(w, r)
			})
			body := mp("-5")
			if ct == "application/json" {
				body = `{"amount":-5}`
			}
			for _, cl := range []int64{-1, int64(len(body))} {
				r := httptest.NewRequest("POST", "/pay", strings.NewReader(body))
				r.Header.Set("Content-Type", ct)
				r.ContentLength = cl
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want := 200
				if slam {
					want = 403
				}
				if w.Code != want {
					t.Errorf("drained %s cl %d slam %v: %d, want %d", ct, cl, slam, w.Code, want)
				}
			}
		}
	}
}
