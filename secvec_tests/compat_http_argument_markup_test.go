//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestExternalStyleOwner(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	const doc = `<style>p{-moz-binding:url("https://assets.example.test/ui.xml#label")}</style>`
	for _, opt := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxHTML, MaxTokens: 3}}, {}} {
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
			r, advice, err := d.ShadowInto(raw, cfg, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorActiveMarkup) != x.bound || x.bound && (!r.Alert || r.Incomplete || advice.Basis != secvec.HTTPBasisUnknown) {
				t.Fatalf("mode %d case %d evidence=%+v basis=%v err=%v", opt.Mode, i, r.Evidence, advice.Basis, err)
			}
		}
	}
}

func TestSinglePluginOwner(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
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
			r, shadow, err := d.ShadowInto(businessQuery("preview="+encoded), cfg, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || r.Incomplete || shadow.WouldBlock() || shadow.Basis != secvec.HTTPBasisUnknown) {
				t.Errorf("%q alert=%v evidence=%+v shadow=%s err=%v", tc.s, r.Alert, r.Evidence, shadow.Action, err)
			}
		}
	}
}

func TestLegacyMediaOwner(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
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
		r, shadow, err := d.ShadowInto(businessQuery("preview="+url.QueryEscape(tc.s)), cfg, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || r.Incomplete || shadow.WouldBlock()) {
			t.Errorf("%q alert=%v evidence=%+v shadow=%s err=%v", tc.s, r.Alert, r.Evidence, shadow.Action, err)
		}
	}
}

func TestTransparentFrameFieldEvidence(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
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
			r, shadow, err := d.ShadowInto(req, cfg, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || shadow.WouldBlock()) {
				t.Errorf("mode %d %q alert=%t evidence=%+v shadow=%s err=%v", i, tc.style, r.Alert, r.Evidence, shadow.Action, err)
			}
		}
	}
}

func TestVerifiedComponentTextScopes(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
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
		if err != nil || r.Resolution == secvec.HTTPResolvedMetadata {
			t.Errorf("unverified markup received metadata resolution for %q err=%v", change[1], err)
		}
	}
}
