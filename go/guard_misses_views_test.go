package xdefend

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
)

// A report-only body view must never suppress a hard rule that matches a LATER view of the same body.
// Mirrors front/test/regressions.test.js "finding 2". View 1 is a content-field <script> (REPORT-only,
// xss.stored-script soft); a later view reads as an SSRF to the metadata host (hard). Block mode must 403
// the SSRF, not swallow it as the content report. On the pre-fix code the view loop returned on the first
// (soft) view and this decided rule=xss.stored-script with no 403.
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
	// two content-field views, both only a REPORT-only content hit: a content field is never refused in block mode.
	d := g.Decide(viewsInfo("203.0.113.11", jsObject{{"body", "<script>x</script>"}}, jsObject{{"body", "hello"}}))
	if d.Respond != nil {
		t.Fatalf("soft-only must not be refused in block mode, got respond=%v rule=%q", d.Respond, d.Rule)
	}
	if d.Rule != "xss.stored-script" {
		t.Fatalf("soft-only must report xss.stored-script, got rule=%q", d.Rule)
	}
}

// No shared state leaks across concurrent requests: a never-markup refusal (name field) and a content report
// (body field) fired in parallel must each keep their own verdict. Run with -race.
func TestMultiViewConcurrentNoStateLeak(t *testing.T) {
	g := New(Options{Mode: Block})
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan string, n*2)
	for i := 0; i < n; i++ {
		i := i
		wg.Add(2)
		// never-markup refusal: a <script> under "name" is refused (hard), expect 403 xss.stored-script
		go func() {
			defer wg.Done()
			ip := fmt.Sprintf("198.%d.100.1", i%200+1)
			d := g.Decide(viewsInfo(ip, jsObject{{"name", "<script>x</script>"}}))
			if d.Respond == nil || d.Respond.Status != 403 || d.Rule != "xss.stored-script" {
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
