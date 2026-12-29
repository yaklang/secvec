//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestDetachedElementFacts(t *testing.T) {
	b := ragel.NewBuilder()
	p := vecplan.Markup()
	if err := b.ObserveElements(p); err != nil {
		t.Fatal(err)
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	for _, q := range []*ragel.Program{prog, prog.PureGoView()} {
		rs, err := q.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		var snapshot ragel.ElementFacts
		var ok bool
		onResult := func(o ragel.RegionOutput) { snapshot, ok = p.Capture(o.Facts(), ragel.ViewSpec{}) }
		deliver := func(raw []byte) {
			if err := rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, onResult); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Push(0, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := rs.Finish(); err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			input string
			check func(projector.TagMarkupFacts) bool
		}{
			{" <item><a title='1 > 0'/></item> ", func(x projector.TagMarkupFacts) bool { return x.BalancedXML && x.ActiveRegionStart < 0 }},
			{"<Item></item>", func(x projector.TagMarkupFacts) bool { return !x.BalancedXML }},
			{"<HTML><button>Title</button></hTml>", func(x projector.TagMarkupFacts) bool { return x.ClosedHTMLDoc && !x.HasBodyTagAttr }},
			{"<html><section data-column='left'></section></html>", func(x projector.TagMarkupFacts) bool { return x.ClosedHTMLDoc && x.HasBodyTagAttr }},
			{"<input style='opacity:0; position: fixed'/>", func(x projector.TagMarkupFacts) bool { return x.ClosedComponent && x.InlineStyleBits == 3 }},
			{"<input style='opacity:10; position: fix'/>", func(x projector.TagMarkupFacts) bool { return x.InlineStyleBits == 0 }},
			{"<input style='POSITION:\u2028fixed; pointer-events:none'/>", func(x projector.TagMarkupFacts) bool { return x.InlineStyleBits == 4 }},
			{"<button onFocus={choose}>Title</button>", func(x projector.TagMarkupFacts) bool {
				return x.HasJSXEventAttr && !x.HasJSXCallNoArrow && x.JSXEventCount == 1 && !x.HasEventAttr
			}},
			{"<button onFocus={choose()}>Title</button>", func(x projector.TagMarkupFacts) bool { return x.HasJSXCallNoArrow && !x.HasEventAttr }},
			{"<script type='application/json'> {\"v\":[\"}\",1]} </script>", func(x projector.TagMarkupFacts) bool { return x.ClosedSchemaJSON && !x.HasFlaggedTag }},
			{"<script type='application/json'> {} {} </script>", func(x projector.TagMarkupFacts) bool { return !x.ClosedSchemaJSON }},
			{"<form title='one'></form>", func(x projector.TagMarkupFacts) bool { return x.ClosedHTMLForm }},
			{"<form title='two//three'></form>", func(x projector.TagMarkupFacts) bool { return !x.ClosedHTMLForm }},
		} {
			buf := []byte(tc.input)
			deliver(buf)
			if !ok {
				t.Fatalf("no result for %q", tc.input)
			}
			got := snapshot
			clear(buf)
			deliver([]byte("no elements here"))
			if ok {
				t.Fatal("stale element facts")
			}
			x := projector.Markup(got)
			if !tc.check(x) {
				t.Errorf("%s: %+v", tc.input, x)
			}
		}
	}
}
