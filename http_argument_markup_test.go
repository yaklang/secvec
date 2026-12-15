//go:build minirehs_regions

package secvec

import (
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
