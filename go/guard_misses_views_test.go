package xdefend

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
)

// A report-only body view must never suppress a hard rule that matches a LATER view of the same body.
func viewsInfo(ip string, views ...any) Info {
	return Info{Method: "POST", URL: "/x", Headers: http.Header{}, IP: ip, Body: bodyViews{views: views}}
}

const metaURL = "http://169.254.169.254/latest/meta-data/"

func TestMultiViewSoftDoesNotSuppressLaterHard(t *testing.T) {
	g := New(Options{Mode: Block})
	soft := jsObject{{"body", "<script>x</script>"}}
	hard := jsObject{{"u", metaURL}}

	d := g.Decide(viewsInfo("203.0.113.9", soft, hard))
	if d.Rule != "ssrf.metadata-host" || d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("soft view 1 + hard view 2: want ssrf.metadata-host 403, got rule=%q respond=%v", d.Rule, d.Respond)
	}

	// reverse order: the hard view decides at once
	d = g.Decide(viewsInfo("203.0.113.10", hard, soft))
	if d.Rule != "ssrf.metadata-host" || d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("hard view 1 + soft view 2: want ssrf.metadata-host 403, got rule=%q respond=%v", d.Rule, d.Respond)
	}
}

func TestMultiViewSoftOnlyStillReportsNeverRefuses(t *testing.T) {
	g := New(Options{Mode: Block})
	// two views, both report only: a report-only match is never refused in block mode.
	d := g.Decide(viewsInfo("203.0.113.11", jsObject{{"body", "<script>x</script>"}}, jsObject{{"body", "hello"}}))
	if d.Respond != nil {
		t.Fatalf("soft-only must not be refused in block mode, got respond=%v rule=%q", d.Respond, d.Rule)
	}
	if d.Rule != "xss.stored-script" {
		t.Fatalf("soft-only must report xss.stored-script, got rule=%q", d.Rule)
	}
}

// No shared state leaks across concurrent requests: a hard refusal (SSRF) and a content report
// (body field) fired in parallel must each keep their own verdict. Run with -race.
func TestMultiViewConcurrentNoStateLeak(t *testing.T) {
	g := New(Options{Mode: Block})
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan string, n*2)
	for i := 0; i < n; i++ {
		i := i
		wg.Add(2)
		// hard refusal: an SSRF to the metadata host is refused (hard), expect 403 ssrf.metadata-host
		go func() {
			defer wg.Done()
			ip := fmt.Sprintf("198.%d.100.1", i%200+1)
			d := g.Decide(viewsInfo(ip, jsObject{{"u", metaURL}}))
			if d.Respond == nil || d.Respond.Status != 403 || d.Rule != "ssrf.metadata-host" {
				errs <- fmt.Sprintf("refusal leaked: rule=%q respond=%v", d.Rule, d.Respond)
			}
		}()
		// content report: a <script> under "body" is reported (soft), never refused
		go func() {
			defer wg.Done()
			ip := fmt.Sprintf("198.%d.100.2", i%200+1)
			d := g.Decide(viewsInfo(ip, jsObject{{"body", "<script>x</script>"}}))
			if d.Respond != nil {
				errs <- fmt.Sprintf("report leaked a refusal: rule=%q respond=%v", d.Rule, d.Respond)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

// Strict uploads: an unread upload is reported as in the last release, also when a report-only rule matches.
func TestUnscannedUploadIsTheOnlyReport(t *testing.T) {
	file := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n bytes\r\n--XB--\r\n"
	for _, c := range []struct {
		mode   Mode
		status int
		action string
	}{{Block, 403, "blocked"}, {Observe, 200, "observed"}} {
		var s seen
		var evs sink
		h := New(Options{Mode: c.mode, Hints: Bool(false), StrictUploads: true, OnEvent: evs.fn()}).Middleware(s.handler())
		w := serve(h, post("/upload?tip=-5", "multipart/form-data; boundary=XB", file))
		if ev := oneEvent(t, &evs); w.Code != c.status || ev.RuleID != "body.unscanned" || ev.Action != c.action {
			t.Errorf("%v: status %d, event %+v", c.mode, w.Code, ev)
		}
	}
}

func TestXSSStoredRefuseRoutesAreCopied(t *testing.T) {
	routes := []string{"/api/profile"}
	g := New(Options{Mode: Block, Hints: Bool(false), XSSStoredRefuseRoutes: routes})
	routes[0] = "/api/other"
	for path, refused := range map[string]bool{"/api/profile": true, "/api/other": false} {
		d := g.Decide(Info{Method: "POST", URL: path, Headers: http.Header{}, IP: "203.0.113.9", Body: `{"name":"<script>x</script>"}`})
		if (d.Respond != nil) != refused {
			t.Errorf("%s: %+v", path, d)
		}
	}
}
