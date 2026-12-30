package xdefend

// The XDefend request rules, ported from rules.js. Every number, set, pattern and answer comes from the embedded
// rules.json (generated from the JavaScript rules by scripts/export-rules.mjs); this file implements the named
// procedures of rules.js and must give the same answers as the JavaScript guard on conformance/cases.json.
// Regexes are Go's RE2: the "portable" forms of rules.json, and the RE2 routes for the four patterns RE2 cannot read.
// No pattern is compiled with (?i): Go's case folding also folds the long s (U+017F) into s and the Kelvin sign (U+212A)
// into k, where JS (no u flag) folds ASCII only, so the portable forms spell every letter as a pair ([sS]) instead
// (conformance cases r0254 "\u017fqlmap" and r0255 "Ni\u212ato" prove it).

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

//go:embed rules.json
var rulesJSON []byte

type patternSpec struct {
	JS          string  `json:"js"`
	Flags       string  `json:"flags"`
	Portable    string  `json:"portable"`
	RE2         bool    `json:"re2"`
	RE2Portable *string `json:"re2Portable"`
}

type clampSpec struct{ Default, Min, Max float64 }

type responseSpec struct {
	Status           int
	Text             string
	RetryAfterHeader string
}

type ruleSpec struct {
	Order         int
	ID            string
	Family        string
	Title         string
	ConsoleToggle bool
}

var spec struct {
	Format         string
	FormatVersion  int
	XdefendVersion string
	Rules          []ruleSpec
	Patterns       map[string]patternSpec
	Constants      struct {
		JwtHeaderMax       int
		URLParseMax        int
		SlashlessMax       int
		MaxBodyDefault     int
		MaxBodyCap         int
		PathMax            int
		QueryMax           int
		MetadataNames      []string
		MetadataV4         []string
		LinkLocalV4        string
		MetadataV6         string
		MetadataV6Net      string
		DotSegmentOk       []string
		MoneyFields        []string
		NewMoneyFields     []string
		MoneyBoundParents  []string
		MoneyOrderSortable []string
		ConsoleToggles     []string
		HostIgnored        [][2]rune
	}
	Guard struct {
		NetCap       int
		WideCap      int
		BodyReadCap  int
		BlockSeconds clampSpec
		RateLimit    struct{ Matches, PerSeconds, HoldSeconds clampSpec }
		ProxyHops    clampSpec
		MaxSources   clampSpec
		Responses    struct {
			Blocked, Limited, DecoyRoute, DecoyCanary responseSpec
			ContentType                               string
		}
	}
	Hint   struct{ Line, Observed, Blocked string }
	Decoys struct {
		CredentialHeaders []string
		BlockSecondsMax   float64
		BlockTableMax     int
	}
}

// the compiled patterns the code uses (portable forms, or the RE2 routes)
var pat struct {
	sqliTautology, sqliUnionSelect, sqliStackedQuery, sqliTimeDelay, xssScriptOrJsUrl, bearerPrefix, jwtAlgNone,
	storedScript, xssContentKey, xssNeverMarkupKey,
	moneyNegativeBody, moneyNegativeBodyStrict, scannerUa, traversal, overlong, metadataNameText, metadataLiteral,
	urlStart, authorityEnd, slashlessEnd, hostParseHint, nonASCII, portTail, wsRun, jsonEscape, ipToken, keyFile,
	handler, backstop, decOctet *regexp.Regexp
}

func compilePattern(name string, anchored bool) *regexp.Regexp {
	p, ok := spec.Patterns[name]
	if !ok {
		panic("xdefend: rules.json has no pattern " + name)
	}
	src := p.Portable
	if !p.RE2 {
		if p.RE2Portable == nil {
			panic("xdefend: pattern " + name + " has no RE2 route")
		}
		src = *p.RE2Portable
	}
	if anchored {
		src = "^(?:" + src + ")"
	}
	return regexp.MustCompile(src)
}

// Rule is one request rule, in match order.
type Rule struct {
	ID, Family, Title string
	test              func(c *requestContext) bool
	// soft (optional): when set and it returns true for a matching request, this is a REPORT-only hit that yields to any
	// LATER rule and is never refused (reported in both modes). Only xss.stored-script sets it (a content-field hit).
	soft func(c *requestContext) bool
}

// allRules is every rule, in match order (the first rule that matches decides).
var allRules []Rule

var dotSegmentOk map[string]bool

// the field names a web app only ever sends non-negative (money and counts); read whole and ASCII-lower. BOTH the
// body and the query detection use it, so they cannot drift.
var moneyFields map[string]bool
var newMoneyFields map[string]bool     // names whose WHOLE query value must be a number (tip, gratuity, seat counts)
var moneyBoundParents map[string]bool  // sort/filter/range parents: a money leaf directly under one is a bound
var moneyOrderSortable map[string]bool // 'order' is a bound only for these leaves (price/amount/total)

// asciiLower lower-cases A-Z only, so no Unicode fold can reach a money name (same ASCII-fold invariant as the patterns).
func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// the portable whitespace class (scripts/export-rules.mjs JS_WS): matches JS \s EXACTLY, so the value tests catch a
// no-break space between the minus and the digit (Go's own \s is ASCII only and would miss it — F6).
const moneyWS = `[\t\n\x0b\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`

var moneyNegPrefix = regexp.MustCompile(`^-` + moneyWS + `*[0-9]`)                                              // ORIGINAL: begins with a negative number
var moneyNegNew = regexp.MustCompile(`^` + moneyWS + `*"?-[0-9][0-9.]*(?:[eE][+-]?[0-9]+)?"?` + moneyWS + `*$`) // NEW: the WHOLE value is a negative number ("-5x"/"-5abc" a documented limit, not caught)
var moneyNegOne = regexp.MustCompile(`^-` + moneyWS + `*0*1(?:\.0+)?` + moneyWS + `*$`)                         // exactly -1

// moneyNegativeQueryHit is the negative-money QUERY detection by parameter iteration (no backtracking, no separator
// blind spot). The LEAF is the last non-numeric key segment; the DIRECT parent is the segment immediately before it.
// Fire when the leaf (ASCII-lower) is a money field AND its value passes that name's test (NEW: the whole value is a
// negative number; ORIGINAL: it begins with one) — UNLESS the leaf sits directly under a NAMED sort/filter/range bound
// parent (for 'order' only a sortable leaf at value -1). A numeric index before the leaf (items[0][quantity]=-5,
// order[0][quantity]=-1) is a real quantity and FIRES. (strings.FieldsFunc already drops the empty [] segments.)
func moneyNegativeQueryHit(c *requestContext) bool {
	// the bound exemption is only safe on a READ (GET/HEAD); on a mutation the same param sets a negative amount and fires
	safe := c.method == "GET" || c.method == "HEAD"
	for _, p := range c.params {
		if !p.hasV {
			continue
		}
		segs := strings.FieldsFunc(p.k, func(r rune) bool { return r == '[' || r == ']' || r == '.' })
		leafIdx := -1
		var leaf string
		for i := len(segs) - 1; i >= 0; i-- {
			if isAllDigits(segs[i]) {
				continue
			}
			leaf, leafIdx = segs[i], i
			break
		}
		if leafIdx < 0 {
			continue
		}
		name := asciiLower(leaf)
		if !moneyFields[name] {
			continue
		}
		var ok bool
		if newMoneyFields[name] {
			ok = moneyNegNew.MatchString(p.v)
		} else {
			ok = moneyNegPrefix.MatchString(p.v)
		}
		if !ok {
			continue
		}
		if safe && leafIdx > 0 {
			parent := segs[leafIdx-1] // the nearest non-empty segment (empties are already dropped)
			if !isAllDigits(parent) {
				pp := asciiLower(parent)
				if moneyBoundParents[pp] {
					if pp != "order" {
						continue // a sort/filter/range bound
					}
					if moneyOrderSortable[name] && moneyNegOne.MatchString(p.v) {
						continue // order[price]=-1 is a sort direction
					}
				}
			}
		}
		return true
	}
	return false
}

// ---- the stored-XSS rule's key-aware body walk (rules.js storedScriptScan) ------------------------------------------
// storedScriptSig: a <script tag OR an inline event handler (the shared xssUnit tokenizer / backstop); NO javascript:
// branch (free text like "JavaScript: The Good Parts" must not fire).
func storedScriptSig(s string) bool { return pat.storedScript.MatchString(s) || xssUnit(s) }

// a content field (REPORT only, never refuse); checked FIRST so it wins when a key matches both classes.
func storedContentKey(k string) bool { return pat.xssContentKey.MatchString(k) }

// a never-markup field (REFUSE), only when NOT a content field.
func storedNeverMarkupKey(k string) bool {
	return !storedContentKey(k) && pat.xssNeverMarkupKey.MatchString(k)
}

type storedScan struct{ fired, refuseKey bool }

type storedFrame struct {
	v      any
	key    string
	hasKey bool // a keyless / top-level string has hasKey=false
}

// storedScriptWalk walks a parsed body keeping each string's immediate object key (an array element inherits the nearest
// object key). fired = any value has the signature; refuseKey = at least one firing value sits under a never-markup key.
// Iterative; the parsed JSON (jsObject / []any) is a tree, so no cycle guard is needed.
func storedScriptWalk(root any) storedScan {
	var res storedScan
	stack := []storedFrame{{v: root}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := f.v.(type) {
		case string:
			if storedScriptSig(x) {
				res.fired = true
				if f.hasKey && storedNeverMarkupKey(f.key) {
					res.refuseKey = true
				}
			}
		case []any:
			for i := len(x) - 1; i >= 0; i-- {
				stack = append(stack, storedFrame{v: x[i], key: f.key, hasKey: f.hasKey})
			}
		case jsObject:
			for _, p := range x {
				stack = append(stack, storedFrame{v: p.v, key: p.k, hasKey: true})
			}
		}
	}
	return res
}

// storedScriptScan: a body the app parsed into a container (bodyObj) is walked whole; otherwise the body TEXT is
// JSON-parsed ONLY when it was read whole (not truncated) — a cut or non-JSON body never fires.
func storedScriptScan(c *requestContext) storedScan {
	if c.bodyObj != nil {
		return storedScriptWalk(c.bodyObj)
	}
	if c.body != "" && !c.truncated {
		if doc, err := jsonParse(c.body); err == nil {
			return storedScriptWalk(doc)
		}
	}
	return storedScan{}
}

// storedScriptSoft: the hit is REPORT-only (a content field, not a never-markup key, and not an opted-in route), so it
// yields to any later hard rule and is never refused.
func storedScriptSoft(c *requestContext) bool {
	// report-only by DEFAULT for every key (a title/name may mention <script>); refusing is the per-route opt-in only.
	s := storedScriptScan(c)
	return s.fired && !c.xssRefuseRoute
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func init() {
	if err := json.Unmarshal(rulesJSON, &spec); err != nil {
		panic("xdefend: rules.json does not parse: " + err.Error())
	}
	if spec.Format != "xdefend-rules" || spec.FormatVersion != 1 {
		panic("xdefend: rules.json has a format this version does not read")
	}
	pat.sqliTautology = compilePattern("sqliTautology", true)
	pat.sqliUnionSelect = compilePattern("sqliUnionSelect", false)
	pat.sqliStackedQuery = compilePattern("sqliStackedQuery", false)
	pat.sqliTimeDelay = compilePattern("sqliTimeDelay", false)
	pat.xssScriptOrJsUrl = compilePattern("xssScriptOrJsUrl", false)
	pat.storedScript = compilePattern("storedScript", false)
	pat.xssContentKey = compilePattern("xssContentKey", false)
	pat.xssNeverMarkupKey = compilePattern("xssNeverMarkupKey", false)
	pat.bearerPrefix = compilePattern("bearerPrefix", false)
	pat.jwtAlgNone = compilePattern("jwtAlgNone", false)
	pat.moneyNegativeBody = compilePattern("moneyNegativeBody", false)
	pat.moneyNegativeBodyStrict = compilePattern("moneyNegativeBodyStrict", false)
	pat.scannerUa = compilePattern("scannerUa", false)
	pat.traversal = compilePattern("traversal", false)
	pat.overlong = compilePattern("overlong", false)
	pat.metadataNameText = compilePattern("metadataNameText", false)
	pat.metadataLiteral = compilePattern("metadataLiteral", false)
	pat.urlStart = compilePattern("urlStart", false)
	pat.authorityEnd = compilePattern("authorityEnd", false)
	pat.slashlessEnd = compilePattern("slashlessEnd", false)
	pat.hostParseHint = compilePattern("hostParseHint", false)
	pat.nonASCII = compilePattern("nonAscii", false)
	pat.portTail = compilePattern("portTail", false)
	pat.wsRun = compilePattern("wsRun", false)
	pat.jsonEscape = compilePattern("jsonEscape", false)
	pat.ipToken = compilePattern("ipToken", false)
	pat.keyFile = compilePattern("keyFile", false)
	pat.handler = compilePattern("handler", true)
	pat.backstop = compilePattern("backstop", false)
	pat.decOctet = compilePattern("decOctet", false)
	if _, ok := spec.Patterns["jwtSegment"]; !ok {
		panic("xdefend: rules.json has no pattern jwtSegment")
	}
	initHosts()
	dotSegmentOk = map[string]bool{}
	for _, s := range spec.Constants.DotSegmentOk {
		dotSegmentOk[s] = true
	}
	moneyFields = map[string]bool{}
	for _, s := range spec.Constants.MoneyFields {
		moneyFields[s] = true
	}
	newMoneyFields = map[string]bool{}
	for _, s := range spec.Constants.NewMoneyFields {
		newMoneyFields[s] = true
	}
	moneyBoundParents = map[string]bool{}
	for _, s := range spec.Constants.MoneyBoundParents {
		moneyBoundParents[s] = true
	}
	moneyOrderSortable = map[string]bool{}
	for _, s := range spec.Constants.MoneyOrderSortable {
		moneyOrderSortable[s] = true
	}
	rs := append([]ruleSpec(nil), spec.Rules...)
	sort.SliceStable(rs, func(a, b int) bool { return rs[a].Order < rs[b].Order })
	var missing []string
	for _, r := range rs {
		t, ok := ruleTests[r.ID]
		if !ok {
			missing = append(missing, r.ID)
			continue
		}
		allRules = append(allRules, Rule{ID: r.ID, Family: r.Family, Title: r.Title, test: t, soft: ruleSofts[r.ID]})
	}
	if len(missing) > 0 {
		panic(fmt.Sprintf("xdefend: rules.json names rules this version does not implement: %s", strings.Join(missing, ", ")))
	}
}

// ---- sqliTautology through its RE2 route ----------------------------------------------------------------------------

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// sqliTautology: the re2Portable form anchored at EVERY ' of the text; a hit when group 1 == group 3, group 5 equals
// group 2 ignoring ASCII case, and the character after group 5 is not a word character.
func sqliTautology(s string) bool {
	for i := strings.IndexByte(s, '\''); i >= 0; {
		m := pat.sqliTautology.FindStringSubmatchIndex(s[i:])
		if m != nil {
			g := func(k int) string {
				if m[2*k] < 0 {
					return ""
				}
				return s[i+m[2*k] : i+m[2*k+1]]
			}
			end := i + m[11]
			if g(1) == g(3) && strings.EqualFold(g(5), g(2)) && isASCII(g(5)) && isASCII(g(2)) && (end >= len(s) || !isWordByte(s[end])) {
				return true
			}
		}
		j := strings.IndexByte(s[i+1:], '\'')
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return false
}

// ---- the SSRF rule (rules.js ssrfUnits, ssrfHit) ----------------------------------------------------------------------

const mark, quote = "\uFFFF", "\uFFFE"

func walkStrings(root any, units []string) []string {
	stack := []any{root}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := v.(type) {
		case string:
			units = append(units, x)
		case []any:
			for i := len(x) - 1; i >= 0; i-- {
				stack = append(stack, x[i])
			}
		case jsObject:
			for _, p := range x {
				units = append(units, p.k)
				stack = append(stack, p.v)
			}
		}
	}
	return units
}

func isHighSurrogateHex(h string) (rune, bool) {
	var v rune
	for i := 0; i < 4; i++ {
		v = v<<4 | rune(hexVal(h[i]))
	}
	return v, v >= 0xD800 && v <= 0xDBFF
}

// undoEscapes undoes every JSON escape of a body text in one pass (rules.js JSON_ESC): \" becomes QUOTE, an escape
// that cannot be undone becomes MARK. A \uD8xx\uDCxx pair becomes its character; a lone surrogate becomes U+FFFD.
func undoEscapes(body string) string {
	ms := pat.jsonEscape.FindAllStringSubmatchIndex(body, -1)
	if ms == nil {
		return body
	}
	var b strings.Builder
	b.Grow(len(body))
	last := 0
	for k := 0; k < len(ms); k++ {
		m := ms[k]
		b.WriteString(body[last:m[0]])
		last = m[1]
		switch {
		case m[2] >= 0:
			v, high := isHighSurrogateHex(body[m[2]:m[3]])
			if high && k+1 < len(ms) && ms[k+1][0] == m[1] && ms[k+1][2] >= 0 {
				lo, _ := isHighSurrogateHex(body[ms[k+1][2]:ms[k+1][3]])
				if lo >= 0xDC00 && lo <= 0xDFFF {
					b.WriteRune(0x10000 + (v-0xD800)<<10 + (lo - 0xDC00))
					k++
					last = ms[k][1]
					continue
				}
			}
			switch {
			case v == '"':
				b.WriteString(quote)
			case v >= 0xD800 && v <= 0xDFFF:
				b.WriteRune(utf8.RuneError)
			default:
				b.WriteRune(v)
			}
		case m[4] >= 0:
			switch body[m[4]] {
			case '"':
				b.WriteString(quote)
			case '\\':
				b.WriteByte('\\')
			case '/':
				b.WriteByte('/')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			}
		default:
			b.WriteString(mark)
		}
	}
	b.WriteString(body[last:])
	return b.String()
}

func ssrfUnits(c *requestContext) []string {
	units := []string{c.path}
	for _, p := range c.params {
		units = append(units, p.k)
		if p.hasV {
			units = append(units, p.v)
		}
	}
	if c.bodyObj != nil {
		return walkStrings(c.bodyObj, units)
	}
	if c.body == "" {
		return units
	}
	if doc, err := jsonParse(c.body); err == nil {
		return walkStrings(doc, units)
	}
	t := undoEscapes(c.body)
	for _, raw := range strings.Split(t, `"`) {
		piece := raw
		if strings.Contains(raw, quote) {
			piece = strings.ReplaceAll(raw, quote, `"`)
		}
		units = append(units, piece)
		if strings.IndexByte(piece, '%') >= 0 {
			units = append(units, lenientDecode(piece))
		}
		if strings.IndexByte(piece, '&') >= 0 {
			for _, part := range strings.Split(piece, "&") {
				units = append(units, part)
				if strings.IndexByte(part, '%') >= 0 {
					units = append(units, lenientDecode(part))
				}
			}
		}
	}
	return units
}

func markInURL(u string) bool {
	for _, run := range pat.wsRun.Split(u, -1) {
		m := strings.LastIndex(run, mark)
		if m > 0 && pat.urlStart.MatchString(run[:m]) {
			return true
		}
	}
	return false
}

func dropCRLFTab(s string) string {
	if strings.IndexAny(s, "\t\n\r") < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
}

func ssrfHit(c *requestContext) bool {
	parses := 0
	for _, raw := range ssrfUnits(c) {
		if bareHit(raw) {
			return true
		}
		if jsLen(raw) < 3 || strings.IndexAny(raw, `:/\`) < 0 {
			continue
		}
		u := dropCRLFTab(raw)
		if strings.Contains(u, mark) && markInURL(u) {
			return true
		}
		for _, m := range pat.urlStart.FindAllStringIndex(u, -1) {
			from := m[1]
			to := len(u)
			if c := u[m[1]-1]; c == '/' || c == '\\' {
				if e := pat.authorityEnd.FindStringIndex(u[from:]); e != nil {
					to = from + e[0]
				}
			} else {
				if e := pat.slashlessEnd.FindStringIndex(u[from:]); e != nil {
					to = from + e[0]
				}
				if jsLen(u[from:to]) > spec.Constants.SlashlessMax {
					return true
				}
			}
			authority := stripHostIgnored(u[from:to])
			host := authority[strings.LastIndexByte(authority, '@')+1:]
			if !pat.hostParseHint.MatchString(host) && !pat.nonASCII.MatchString(host) {
				continue
			}
			parses++
			if parses > spec.Constants.URLParseMax {
				return true
			}
			h, ok := whatwgAuthorityHost(authority)
			if !ok {
				if !strings.HasPrefix(host, "[") {
					hh := host
					if loc := pat.portTail.FindStringIndex(hh); loc != nil {
						hh = hh[:loc[0]]
					}
					if embeddedHit(strings.ToLower(hh)) {
						return true
					}
				}
				continue
			}
			h = strings.TrimSuffix(strings.ToLower(h), ".")
			if hostHit(h) || embeddedHit(h) {
				return true
			}
		}
	}
	return false
}

// ---- the secret-file, traversal and XSS rules -----------------------------------------------------------------------

func secretPath(p string) bool {
	vs := []string{p}
	if twice := lenientDecode(p); twice != p {
		vs = append(vs, twice)
	}
	for _, v := range vs {
		for _, seg := range splitAny(v, `/\`) {
			if strings.HasPrefix(seg, ".") && !dotSegmentOk[strings.ToLower(seg)] {
				return true
			}
			if pat.keyFile.MatchString(seg) {
				return true
			}
		}
	}
	return false
}

func travelView(v string) string {
	segs := strings.Split(strings.ReplaceAll(lenientDecode(v), `\`, "/"), "/")
	out := segs[:0:0]
	for i, x := range segs {
		if (x != "" && x != ".") || i == 0 {
			out = append(out, x)
		}
	}
	return strings.Join(out, "/")
}

func isAlphaAt(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	c := s[i]
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isTagSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' }

// hasEventHandler is the one-pass tag tokenizer of rules.js (HTML spec tag states).
func hasEventHandler(s string) bool {
	const (
		text = iota
		tagName
		beforeName
		name
		afterName
		beforeValue
		dq
		sq
		unquoted
		afterQuoted
		selfClosing
	)
	st, i, n := text, 0, len(s)
	for i < n {
		ch := s[i]
		switch st {
		case text:
			if ch == '<' && isAlphaAt(s, i+1) {
				st = tagName
				i += 2
				continue
			}
		case tagName:
			switch {
			case isTagSpace(ch):
				st = beforeName
			case ch == '/':
				st = selfClosing
			case ch == '>':
				st = text
			}
		case beforeName:
			switch {
			case isTagSpace(ch):
			case ch == '/' || ch == '>':
				st = afterName
				continue
			default:
				if pat.handler.MatchString(s[i:]) {
					return true
				}
				st = name
			}
		case name:
			if isTagSpace(ch) || ch == '/' || ch == '>' {
				st = afterName
				continue
			}
			if ch == '=' {
				st = beforeValue
			}
		case afterName:
			switch {
			case isTagSpace(ch):
			case ch == '/':
				st = selfClosing
			case ch == '=':
				st = beforeValue
			case ch == '>':
				st = text
			default:
				if pat.handler.MatchString(s[i:]) {
					return true
				}
				st = name
			}
		case beforeValue:
			if !isTagSpace(ch) {
				switch ch {
				case '"':
					st = dq
				case '\'':
					st = sq
				case '>':
					st = text
				default:
					st = unquoted
				}
			}
		case dq:
			if ch == '"' {
				st = afterQuoted
			}
		case sq:
			if ch == '\'' {
				st = afterQuoted
			}
		case unquoted:
			if isTagSpace(ch) {
				st = beforeName
			} else if ch == '>' {
				st = text
			}
		case afterQuoted:
			switch {
			case isTagSpace(ch):
				st = beforeName
			case ch == '/':
				st = selfClosing
			case ch == '>':
				st = text
			default:
				st = beforeName
				continue
			}
		default: // selfClosing
			if ch == '>' {
				st = text
			} else {
				st = beforeName
				continue
			}
		}
		i++
	}
	return false
}

func handlerBackstop(s string) bool {
	i := strings.IndexByte(s, '<')
	for i >= 0 {
		if !isAlphaAt(s, i+1) {
			j := strings.IndexByte(s[i+1:], '<')
			if j < 0 {
				return false
			}
			i += 1 + j
			continue
		}
		end := strings.IndexByte(s[i:], '>')
		if end >= 0 {
			end += i
		}
		piece := s[i:]
		if end >= 0 {
			piece = s[i:end]
		}
		if pat.backstop.MatchString(piece) {
			return true
		}
		if end < 0 {
			return false
		}
		j := strings.IndexByte(s[end+1:], '<')
		if j < 0 {
			return false
		}
		i = end + 1 + j
	}
	return false
}

func xssUnit(s string) bool {
	return strings.IndexByte(s, '<') >= 0 && (hasEventHandler(s) || handlerBackstop(s))
}

func isJWTChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '/' || c == '=' || c == '-'
}

func jwtAlgNone(c *requestContext) bool {
	a := c.header("authorization")
	p := pat.bearerPrefix.FindStringIndex(a)
	if p == nil || p[0] != 0 {
		return false
	}
	start := p[1]
	max := spec.Constants.JwtHeaderMax
	end := start
	for end < len(a) && end-start <= max && isJWTChar(a[end]) {
		end++
	}
	seg := a[start:end]
	if jsLen(a[:start])-6+len(seg) > max {
		return true
	}
	m1 := strings.ReplaceAll(seg, "=", "")
	if len(m1) < 2 || end >= len(a) || a[end] != '.' {
		return false
	}
	b := strings.NewReplacer("-", "+", "_", "/").Replace(m1) + "==="[(len(m1)+3)%4:]
	text, err := atob(b)
	if err != nil {
		return false
	}
	if pat.jwtAlgNone.MatchString(text) {
		return true
	}
	h, err := jsonParse(text)
	if err != nil {
		return false
	}
	o, ok := h.(jsObject)
	if !ok {
		return false
	}
	alg, _ := o.get("alg")
	s, ok := alg.(string)
	return ok && strings.ToLower(s) == "none"
}

func pq(c *requestContext) string { return c.path + " " + c.query }

// ruleSofts maps a rule id to its soft (report-only) predicate; only xss.stored-script has one (a content-field hit).
var ruleSofts = map[string]func(c *requestContext) bool{
	"xss.stored-script": storedScriptSoft,
}

var ruleTests = map[string]func(c *requestContext) bool{
	"probe.secret-file":  func(c *requestContext) bool { return secretPath(c.path) },
	"sqli.tautology":     func(c *requestContext) bool { return sqliTautology(pq(c)) },
	"sqli.union-select":  func(c *requestContext) bool { return pat.sqliUnionSelect.MatchString(pq(c)) },
	"sqli.stacked-query": func(c *requestContext) bool { return pat.sqliStackedQuery.MatchString(pq(c)) },
	"sqli.time-delay":    func(c *requestContext) bool { return pat.sqliTimeDelay.MatchString(pq(c)) },
	"traversal.parent-dir": func(c *requestContext) bool {
		if pat.traversal.MatchString(travelView(c.path)) {
			return true
		}
		for _, p := range c.params {
			v := p.k
			if p.hasV {
				v = p.v
			}
			if pat.traversal.MatchString(travelView(v)) {
				return true
			}
		}
		return false
	},
	"ssrf.metadata-host": func(c *requestContext) bool { return bareHit(pq(c)+" "+c.body) || ssrfHit(c) },
	"xss.script-tag": func(c *requestContext) bool {
		if pat.xssScriptOrJsUrl.MatchString(c.query) {
			return true
		}
		for _, x := range c.parts {
			if xssUnit(x) {
				return true
			}
		}
		for _, p := range c.params {
			if xssUnit(p.k) || (p.hasV && xssUnit(p.v)) {
				return true
			}
		}
		return false
	},
	"xss.stored-script":  func(c *requestContext) bool { return storedScriptScan(c).fired },
	"authz.jwt-alg-none": jwtAlgNone,
	"encoding.overlong":  func(c *requestContext) bool { return c.malformed },
	"money.negative-amount": func(c *requestContext) bool {
		return pat.moneyNegativeBody.MatchString(c.body) || pat.moneyNegativeBodyStrict.MatchString(c.body) || moneyNegativeQueryHit(c)
	},
	"probe.scanner-ua": func(c *requestContext) bool { return pat.scannerUa.MatchString(c.header("user-agent")) },
}

// ---- the request context ------------------------------------------------------------------------------------------

type param struct {
	k, v string
	hasV bool
}

type requestContext struct {
	method, path, query string
	params              []param
	parts               []string
	malformed           bool
	headers             http.Header
	body                string
	bodyObj             any  // a parsed JSON object or array, walked whole by the SSRF rule
	truncated           bool // the body text was cut at maxBody, or not read as text at all (rules.js requestContext truncated)
	xssRefuseRoute      bool // the guard set this for a canonically-matched xss-stored-refuse route (a content hit refuses there)
}

// headerOf is headers[name] (as given, lower case, or canonical); a list's first value; "" when missing.
func headerOf(h http.Header, name string) string {
	if h == nil {
		return ""
	}
	for _, k := range [3]string{name, strings.ToLower(name), http.CanonicalHeaderKey(name)} {
		if v, ok := h[k]; ok {
			if len(v) == 0 {
				return ""
			}
			return v[0]
		}
	}
	return ""
}

func (c *requestContext) header(name string) string { return headerOf(c.headers, name) }

// normalizeBody turns Info.Body into the body text and, for a parsed object or array, the value the SSRF rule walks.
// maxBody < 0: the whole text (newRequestContext cuts it and records whether it cut).
func normalizeBody(b any, maxBody int) (string, any) {
	text, obj, _ := normalizeBodyRead(b, maxBody)
	return text, obj
}

// normalizeBodyRead is normalizeBody that also says whether the body could not be read as text at all (unread): a
// value encoding/json cannot write (a cycle, a channel, a func, NaN), as JSON.stringify throwing in rules.js.
func normalizeBodyRead(b any, maxBody int) (string, any, bool) {
	switch x := b.(type) {
	case nil:
		return "", nil, false
	case string:
		return cutBody(x, maxBody), nil, false
	case []byte:
		return cutBody(utf8Text(x), maxBody), nil, false
	case parsedJSON:
		t, o := parsedBody(x.v, maxBody)
		return t, o, false
	case json.RawMessage:
		v, err := jsonParse(string(x))
		if err != nil {
			return cutBody(utf8Text(x), maxBody), nil, false
		}
		t, o := parsedBody(v, maxBody)
		return t, o, false
	default:
		v, ok := toJSValue(x)
		if !ok {
			return "", nil, true
		}
		t, o := parsedBody(v, maxBody)
		return t, o, false
	}
}

func parsedBody(v any, maxBody int) (string, any) {
	switch x := v.(type) {
	case jsObject, []any:
		return cutBody(jsonStringify(x), maxBody), x
	case string:
		return cutBody(x, maxBody), nil // the app parsed a JSON string: a string body, as in JS
	}
	return "", nil // a number, true, false or null: JS inspects no body
}

// cutBody is jsSlice, or the whole text when maxBody < 0.
func cutBody(s string, maxBody int) string {
	if maxBody < 0 {
		return s
	}
	return jsSlice(s, maxBody)
}

func clampMaxBody(mb int) int {
	if mb == 0 {
		mb = spec.Constants.MaxBodyDefault
	}
	if mb > spec.Constants.MaxBodyCap {
		mb = spec.Constants.MaxBodyCap
	}
	if mb < 0 {
		mb = 0
	}
	return mb
}

func decParam(x string) string { return lenientDecode(strings.ReplaceAll(x, "+", " ")) }

// isAbsoluteTarget: an absolute-form request target, the scheme in any ASCII case (Go's server lower-cases it).
func isAbsoluteTarget(s string) bool {
	return hasPrefixFold(s, "http://") || hasPrefixFold(s, "https://")
}

// absolutePathSearch is pathname + search of an absolute-form target (rules.js absolutePathSearch). Where the WHATWG
// parser rejects the host but Go's server accepts it (5 IPv4 parts, an IPv6 zone, '<' in a host), it is the text
// after the authority, what the handler routes by, never "/".
func absolutePathSearch(raw string) string {
	if p, err := whatwgPathSearch(raw); err == nil {
		return p
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	rest = strings.TrimLeft(rest, "/")
	i := strings.IndexAny(rest, "/?#\\")
	if i < 0 {
		return "/"
	}
	if rest[i] == '?' || rest[i] == '#' {
		return "/" + rest[i:]
	}
	return rest[i:]
}

// newRequestContext builds the context the rules read (rules.js requestContext). Never panics on odd input.
func newRequestContext(info *Info, inspectBody bool, maxBody int) *requestContext {
	maxBody = clampMaxBody(maxBody)
	raw := info.URL
	if raw == "" {
		raw = "/"
	}
	if isAbsoluteTarget(raw) {
		raw = absolutePathSearch(raw)
	}
	if h := strings.IndexByte(raw, '#'); h >= 0 {
		raw = raw[:h]
	}
	rawPath, rawQuery := raw, ""
	if q := strings.IndexByte(raw, '?'); q >= 0 {
		rawPath, rawQuery = raw[:q], raw[q+1:]
	}
	rawPath = jsSlice(rawPath, spec.Constants.PathMax)
	rawQuery = jsSlice(rawQuery, spec.Constants.QueryMax)
	c := &requestContext{headers: info.Headers}
	if inspectBody {
		full, obj, unread := normalizeBodyRead(info.Body, -1)
		c.body, c.bodyObj, c.truncated = jsSlice(full, maxBody), obj, unread || jsLen(full) > maxBody
	}
	var rawParts []string
	if rawQuery != "" {
		rawParts = strings.Split(rawQuery, "&")
	}
	q := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if i := strings.IndexByte(p, '='); i >= 0 {
			pr := param{k: decParam(p[:i]), v: decParam(p[i+1:]), hasV: true}
			c.params = append(c.params, pr)
			q = append(q, pr.k+"="+pr.v)
			c.parts = append(c.parts, decParam(p))
		} else {
			pr := param{k: decParam(p)}
			c.params = append(c.params, pr)
			q = append(q, pr.k)
		}
	}
	c.method = strings.ToUpper(info.Method)
	if c.method == "" {
		c.method = "GET"
	}
	c.path = lenientDecode(rawPath)
	if c.path == "" {
		c.path = "/"
	}
	c.query = strings.Join(q, "&")
	c.malformed = pat.overlong.MatchString(rawPath) || pat.overlong.MatchString(rawQuery)
	return c
}

func matchRules(c *requestContext, rules []Rule) *Rule {
	var soft *Rule
	for i := range rules {
		if !rules[i].test(c) {
			continue
		}
		// a REPORT-only xss.stored-script content hit is remembered but YIELDS to any later hard match; it is the
		// decision only when nothing after it matches (rules.js matchRules provisional soft).
		if soft == nil && rules[i].soft != nil && rules[i].soft(c) {
			soft = &rules[i]
			continue
		}
		return &rules[i]
	}
	return soft
}
