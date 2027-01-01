package xdefend

// OnInternalError: what happens to a request the guard ITSELF fails on (conformance/internal-error-cases.json).

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type ieRow struct {
	Respond *struct {
		Status int
		Text   string
	}
	Rule *string
}

type ieFile struct {
	Request struct {
		Method, URL, IP string
	}
	Defaults map[string]map[string]string
	Cases    []struct {
		ID, Mode string
		Option   *string
		Expect   map[string]json.RawMessage
	}
	Unknown []string
	Bodies  []struct {
		Name   string
		Body64 []byte
	}
}

func ieGuard(o Options) *Guard {
	o.Hints = Bool(false)
	g := New(o)
	g.rules = []Rule{{ID: "test.throws", test: func(*requestContext) bool { panic("secret detail") }}}
	return g
}

func TestInternalErrorCases(t *testing.T) {
	var f ieFile
	if err := json.Unmarshal(repoFile(t, "conformance/internal-error-cases.json"), &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		raw, _ := json.Marshal(c.Expect)
		if c.Option == nil && c.Expect["allow"] != nil {
			raw = c.Expect[f.Defaults["go"]["rule"]]
		}
		var want ieRow
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		told := 0
		o := Options{Mode: Mode(c.Mode), OnError: func(error) { told++ }}
		if c.Option != nil {
			o.OnInternalError = InternalError(*c.Option)
		}
		d := ieGuard(o).Decide(Info{Method: f.Request.Method, URL: f.Request.URL, IP: f.Request.IP})
		if (d.Respond == nil) != (want.Respond == nil) || d.Respond != nil && (d.Respond.Status != want.Respond.Status || d.Respond.Text != want.Respond.Text) {
			t.Errorf("%s: respond %+v, want %+v", c.ID, d.Respond, want.Respond)
		}
		if want.Rule != nil && d.Rule != *want.Rule {
			t.Errorf("%s: rule %q, want %q", c.ID, d.Rule, *want.Rule)
		}
		if told != 1 {
			t.Errorf("%s: OnError told %d times", c.ID, told)
		}
	}
	if len(f.Bodies) == 0 {
		t.Error("no bodies")
	}
	for _, b := range f.Bodies {
		g := New(Options{Mode: Block, Hints: Bool(false), OnInternalError: AllowOnError, OnError: func(e error) { t.Errorf("%s: OnError %v", b.Name, e) }})
		r := httptest.NewRequest("POST", "/order", bytes.NewReader(b.Body64))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("%s: %d, want 403", b.Name, w.Code)
		}
	}
	for _, v := range f.Unknown {
		if v == "" {
			continue // the zero value of Options is "not set"
		}
		func() {
			defer func() {
				if e := recover(); e == nil || !strings.Contains(e.(string), "OnInternalError must be") {
					t.Errorf("%q: New said %v", v, e)
				}
			}()
			New(Options{OnInternalError: InternalError(v)})
		}()
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("secret detail") }

func TestInternalErrorMiddleware(t *testing.T) {
	for option, status := range map[InternalError]int{"": 200, AllowOnError: 200, RefuseOnError: 403} {
		broken := New(Options{Mode: Block, Hints: Bool(false), OnInternalError: option})
		for name, g := range map[string]*Guard{"rule": ieGuard(Options{Mode: Block, OnInternalError: option}), "adapter": broken} {
			r := httptest.NewRequest("GET", "/hello", nil)
			if name == "adapter" {
				r = httptest.NewRequest("POST", "/hello", panicReader{}) // the middleware panics before Decide runs
				r.ContentLength = 2
				r.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()
			g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).ServeHTTP(w, r)
			if w.Code != status {
				t.Errorf("%s %q: %d, want %d", name, option, w.Code, status)
			}
			if status == 403 && w.Body.String() != "Forbidden" {
				t.Errorf("%s: body %q", name, w.Body.String())
			}
		}
	}
}
