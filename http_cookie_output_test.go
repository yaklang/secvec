//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// Drive the real field router. The only subscriber with access to the
// source fatals if a discharged field ever reaches it. Adjacent identical
// bytes with distinct roles must not inherit the disposition.
func TestCookieOutputDischargesBeforeVisitor(t *testing.T) {
	b := ragel.NewBuilder()
	b.ObserveLiterals(ragel.LiteralBit{Bit: 0, Text: "blue"})
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	e := getRulesEngine()
	ep := compileHTTPFieldEffects(e)
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		w := &HTTPRegionWorkspace{engine: e, sparseActive: true, rankUntil: 0, effectPlan: ep}
		w.scanner, err = p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer w.scanner.Close()
		w.receive = w.resolveCookie
		w.context.screen = true
		w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
		w.views.groups = make(map[httpGroup]httpGroupStats)
		raw := []byte("mint|leaf")
		c := screenCookieFields.Read([]byte("shade=mint|leaf"))
		var event ragel.CookieEvent
		if !c.Next(&event, nil, false) || !event.Value.FormsKnown {
			t.Fatal("missing value")
		}
		for i := 0; i < 6; i++ {
			m := httpFieldMeta{nameBinding: bindingReady}
			m.commitCookieForms(event.Value.Forms)
			switch i {
			case 1:
				m.broken = true
			case 2:
				m.component = httpPair
			case 3:
				m.cookieFragment = true
			case 4:
				m.truncated = true
			}
			w.views.fields = append(w.views.fields, m)
			w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: LocCookie, name: "shade"})
		}
		visits := 0
		w.visit = func(i int, _ []byte, _ *ragel.Scratch) {
			if i == 0 || i == 5 {
				t.Fatal("committed value reached raw visitor")
			}
			visits++
		}
		if err = w.beginFields(ragel.StreamOptions{CollectMorphology: true}); err != nil {
			t.Fatal(err)
		}
		w.scanner.ReuseEqualRegions()
		for i := range w.views.fields {
			if err = w.scanner.OutputNext(ragel.RegionIdentity{Role: cookieOutputRole(&w.views.fields[i]), RawStart: 100 * i}, false); err != nil {
				t.Fatal(err)
			}
			if ok, err := w.scanner.Push(i, raw); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if _, err := w.scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		if visits != 4 || w.zeroSignalSkipped != 2 || w.batchStart != 6 || w.cookieOutput.ready || w.cookieOutput.step.Stage != fielddecision.CookieSettled {
			t.Fatalf("visits %d, skipped %d, batch %d, step %d", visits, w.zeroSignalSkipped, w.batchStart, w.cookieOutput.step.Stage)
		}
		if w.cookieOutput.wire.Start != 500 || w.cookieOutput.wire.End != 500+len(raw) {
			t.Fatal("shared identity lost")
		}
	}
}
