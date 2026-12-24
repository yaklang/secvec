//go:build minirehs_regions

package secvec

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestElementKeyBinding(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: argumentLookup, Field: ragel.FieldPercent}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Assign the callee role to a harmless rendering operation.
	s.SetTokenReducer(func(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
		c := argumentClass(t)
		if t.EqualFold("paint") {
			c = argDialog
		}
		(*argumentState)(r).elementToken(t, c)
	})
	const expr = "key=<b>paint</b>;palette[key](4)"
	for _, tc := range []struct {
		s  string
		ok bool
	}{
		{expr, true}, {expr + ";", true}, {url.QueryEscape(expr), true},
		{strings.Replace(expr, "key=", "Key=", 1), false},
		{strings.Replace(expr, "[key]", "[tag]", 1), false},
		{strings.Replace(expr, "[key]", "[k%65y]", 1), false},
		{strings.Replace(expr, "paint", "color", 1), false},
		{strings.Replace(expr, "</b>", "</i>", 1), false},
		{strings.Replace(expr, ";", "", 1), false},
		{expr[:len(expr)-1], false}, {expr + "text", false},
		{"key=<b>paint</b>;palette[other](4);palette[key](4)", false},
	} {
		b := []byte(tc.s)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			s.Finish()
			f := s.FieldSyntax()
			a := completedArgument(f.Summary, s.FieldReduction())
			if a == nil || a.elementLookup(f.Summary, f, tc.s) != tc.ok {
				t.Fatalf("cut=%d input=%q want=%t", i, tc.s, tc.ok)
			}
		}
	}
}

func TestExternalStyleOwner(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	const doc = `<style>p{-moz-binding:url("https://assets.example.test/ui.xml#label")}</style>`
	for _, opt := range []HTTPStructureOptions{{}, {Mode: HTTPStructureAdaptive}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxHTML, MaxTokens: 3}}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for i, x := range []struct {
			s     string
			bound bool
		}{
			{doc, true},
			{strings.Replace(doc, "-moz-binding", "background", 1), false},
			{strings.Replace(doc, "-moz-binding", "-moz-binding:none;background", 1), false},
			{strings.Replace(doc, "-moz-binding", "--moz-binding", 1), false},
			{strings.Replace(doc, "https://assets.example.test/", "", 1), false},
			{strings.Replace(doc, "-moz-binding", "/*-moz-binding*/background", 1), false},
			{strings.Replace(doc, ")}", "}", 1), false},
			{strings.Replace(doc, "ui.xml", "sample.png", 1), true},
		} {
			raw := businessQuery("theme=" + url.QueryEscape(x.s))
			r, advice, err := d.ShadowInto(raw, cfg, nil, &w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == HTTPBehaviorActiveMarkup) != x.bound || x.bound && (!r.Alert || r.Incomplete || advice.Basis != HTTPBasisUnknown) {
				t.Fatalf("mode %d case %d evidence=%+v basis=%v err=%v", opt.Mode, i, r.Evidence, advice.Basis, err)
			}
		}
	}
}

func TestEmbeddedAccessBinding(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	const src = `src="https://cdn.example.test/viewer"`
	const permission = `allowScriptAccess="always"`
	const asset = `<embed ` + src + ` ` + permission + `>`
	for _, opt := range []HTTPStructureOptions{{}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAdaptive}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: argumentWeb, HTMLAttributes: true}}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxHTML, MaxTokens: 4}}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for i, row := range []struct {
			v        string
			expected bool
		}{
			{asset, true},
			{`<EMBED ` + permission + " " + src + `>`, true},
			{`<embed src="https://cdn.example.test/document.pdf">`, false},
			{`<embed src="viewer" ` + permission + `>`, false},
			{`<embed src="https://" ` + permission + `>`, false},
			{`<embed src="https:///viewer" ` + permission + `>`, false},
			{`<embed ` + src + " " + src + " " + permission + `>`, false},
			{`<embed ` + src + `><embed ` + permission + `>`, false},
			{`<embed ` + src + ` ` + permission, false},
			{`<embed ` + src + ` ` + permission + ` ` + permission + `>`, false},
			{strings.Replace(asset, "always", "sameDomain", 1), false},
			{strings.Replace(asset, "always", "alwaysLater", 1), false},
			{strings.Replace(asset, "allowScriptAccess", "title", 1), false},
			{strings.Replace(asset, "allowScriptAccess", "xllowScriptAccess", 1), false},
			{strings.Replace(asset, "embed", "video", 1), false},
		} {
			raw := businessQuery("preview=" + url.QueryEscape(row.v))
			r, s, e := d.ShadowInto(raw, cfg, nil, &w, HTTPShadowOptions{Input: HTTPInputComplete})
			if e != nil || (r.Evidence.Kind == HTTPBehaviorActiveMarkup) != row.expected || row.expected && (!r.Alert || r.Incomplete || s.WouldBlock() || s.Basis != HTTPBasisUnknown) {
				t.Errorf("mode %d row %d: %v %v %v %v", opt.Mode, i, r.Evidence, r.Alert, s.Basis, e)
			}
			if !opt.Track.HTMLAttributes {
				for i := range r.Regions.Fields {
					if proj, yes := w.RegionStructure(i); yes && proj.HTMLAttributes != (HTMLAttributeProjection{}) {
						t.Fatal("leaked private binding")
					}
				}
			}
		}
	}
}

// Test token ownership without constructing an active document.
func TestWrappedMarkupRoles(t *testing.T) {
	seq := []byte{'>', wrappedScript, '<', '/', wrappedOwner, '>', '>',
		argDialog, '(', argNumber, ')', ';', '<', '<', '/', wrappedOwner, '>',
		'/', wrappedScript, '<', '/', wrappedOwner, '>', '>'}
	check := func(roles []byte, gap int) bool {
		st := wrappedStart
		for i, r := range roles {
			st = wrappedStep(st, r, gap == i, r == wrappedOwner, r == wrappedScript)
		}
		return st == wrappedDone
	}
	for _, skip := range [][]byte{nil, {argNumber}, {';'}, {argNumber, ';'}} {
		var roles []byte
		for _, c := range seq {
			if bytes.IndexByte(skip, c) < 0 {
				roles = append(roles, c)
			}
		}
		if !check(roles, -1) || check(append(roles, ';'), -1) {
			t.Fatal("call boundary changed")
		}
		for j, c := range roles {
			if check(roles, j) || check(roles[:j], -1) {
				t.Fatalf("accepted gap or truncation at %d", j)
			}
			roles[j] = argName
			if check(roles, -1) {
				t.Fatalf("accepted unrelated token at %d", j)
			}
			roles[j] = c
		}
	}
	s := &ragel.SyntaxSummary{Processed: 53, Bytes: 53}
	a := argumentState{argFacts: wrappedDone << bindingShift, argFirstCall: 1, argEnd: 53}
	if !a.wrappedCallBound(s) {
		t.Fatal("lost complete invocation")
	}
	s.Processed++
	if a.wrappedCallBound(s) {
		t.Fatal("accepted trailing bytes")
	}
	s.Processed--
	s.Markup.Status = ragel.SyntaxTruncated
	if a.wrappedCallBound(s) {
		t.Fatal("accepted truncated markup")
	}
}

// The short-name ID must survive the field decoder's first fork.
// A harmless label can never provide the executable tag or the call.
func TestWrappedMarkupIdentity(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: argumentWeb, Field: ragel.FieldPercent}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(reduceWebArgument)
	for _, tc := range []struct {
		v     string
		owner bool
	}{
		{"<</Label%3E", true}, {"%3C%3C%2FTiLe%3e", true},
		{"<</tag2>", false}, {"<</longerthantheshortid>", false}, {" <</tile>", false},
		{"<</tile >", false}, {"<</tile>label", false}, {"<</tile>label</tile>>paint()", false},
	} {
		b := []byte(tc.v)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			s.Finish()
			a := (*argumentState)(s.FieldReduction())
			if a == nil || a.wrappedCallBound(s.FieldSyntax().Summary) || (a[argFacts]>>bindingShift == wrappedStart+1) != tc.owner || (a[argParent] != 0) != tc.owner {
				t.Fatalf("wrong owner state at %d for %q", i, tc.v)
			}
		}
	}
}

func TestSinglePluginOwner(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	const remote = `https://cdn.example.test/viewer`
	const permit = `allowScriptAccess="always"`
	const code = `code="` + remote + `"`
	const resource = `data="` + remote + `"`
	const kind = `type="text/x-scriptlet"`
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{`<object ` + resource + ` ` + kind + `></object>`, true},
		{`<OBJECT ` + kind + ` ` + resource + `></OBJECT>`, true},
		{`<embed ` + code + ` ` + permit + `>`, true},
		{`<embed ` + permit + ` src="` + remote + `"></embed>`, true},
		{`<embed ` + code + ` allowScriptAccess="sameDomain">`, false},
		{`<embed code="/images" ` + permit + `>`, false},
		{`<object ` + kind + `></object><object ` + resource + `></object>`, false},
		{`<object type="application/pdf" ` + resource + `></object>`, false},
		{`<object ` + kind + ` ` + resource + ` ` + resource + `></object>`, false},
		{`<object ` + kind + ` ` + resource + `>`, false},
		{`<embed ` + code + ` ` + permit + `></object>`, false},
	} {
		for _, encoded := range []string{url.QueryEscape(tc.s), strings.ReplaceAll(url.QueryEscape(tc.s), "+", "%20")} {
			r, shadow, err := d.ShadowInto(businessQuery("preview="+encoded), cfg, nil, &w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || r.Incomplete || shadow.WouldBlock() || shadow.Basis != HTTPBasisUnknown) {
				t.Errorf("%q alert=%v evidence=%+v shadow=%s err=%v", tc.s, r.Alert, r.Evidence, shadow.Action, err)
			}
		}
	}
}

func TestLegacyMediaOwner(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{`<img src="livescript:document.demo=true;">`, true},
		{`<IMG SRC="mocha:window.feature_2=12;">`, true},
		{`<img src="mocha:example">`, false},
		{`<img src="custom:document.demo=true;">`, false},
		{`<img src="https://assets.example.test/?document.demo=true;">`, false},
		{`<img src="mocha:document.demo==true;">`, false},
		{`<img src="mocha:document.demo=">`, false},
		{`<img title="mocha:document.demo=true;">`, false},
		{`<img src="mocha:document.demo=true;" src="image.png">`, false},
		{`<img src="mocha:document.demo=true;"`, false},
	} {
		r, shadow, err := d.ShadowInto(businessQuery("preview="+url.QueryEscape(tc.s)), cfg, nil, &w, HTTPShadowOptions{Input: HTTPInputComplete})
		if err != nil || (r.Evidence.Kind == HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || r.Incomplete || shadow.WouldBlock()) {
			t.Errorf("%q alert=%v evidence=%+v shadow=%s err=%v", tc.s, r.Alert, r.Evidence, shadow.Action, err)
		}
	}
}

func TestTransparentFrameFieldEvidence(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	const layout = "position:fixed;opacity:0;inset:0"
	for _, tc := range []struct {
		style string
		want  bool
	}{
		{layout, true},
		{layout + ";pointer-events:none", false},
		{"opacity:0", false},
	} {
		for i, req := range scalarRequests("<iframe style='" + tc.style + "' src='/preview'></iframe>")[:4] {
			r, shadow, err := d.ShadowInto(req, cfg, nil, &w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || shadow.WouldBlock()) {
				t.Errorf("mode %d %q alert=%t evidence=%+v shadow=%s err=%v", i, tc.style, r.Alert, r.Evidence, shadow.Action, err)
			}
		}
	}
}

func TestVerifiedComponentTextScopes(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, v := range []string{
		"<button className='primary' type='button' onClick={handleOpen}>Open</button>",
		"<input value={state.title} onChange={event => setTitle(event.target.value)}/>",
	} {
		for i, req := range scalarRequests(v)[:3] {
			r, err := d.DetectInto(req, cfg, nil, &w)
			if err != nil || r.Alert {
				t.Errorf("transport %d input %q alert=%t evidence=%+v err=%v", i, v, r.Alert, r.Evidence, err)
			}
		}
	}
	const field = `{"v":"\u003cbutton type='button' className='primary' onClick={handleOpen}\u003eOpen\u003c/button\u003e"}`
	for _, change := range [][2]string{
		{"handleOpen", `\u0068andleOpen`}, {"handleOpen", "handleOpen()"},
		{"onClick", "onFocus={another} onClick"}, {"className", "class"},
	} {
		body := strings.Replace(field, change[0], change[1], 1)
		r, err := d.DetectInto(bulkRequest("application/json", body), cfg, nil, &w)
		if err != nil || r.Resolution == HTTPResolvedMetadata {
			t.Errorf("unverified markup received metadata resolution for %q err=%v", change[1], err)
		}
	}
}
