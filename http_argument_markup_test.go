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
