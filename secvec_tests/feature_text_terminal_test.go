package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Keep the full action consumer subscribed as the independent oracle.
// A short prefix can certify a complete scalar only when it has no
// remaining obligations in the committed word and grammar.
func TestTextTerminalMinimumWidth(t *testing.T) {
	var ss secvec.FieldSession
	var admitted, rejected int
	var first ragel.ViewFacts
	observe := func(x secvec.FieldResult) {
		if x.Identity.Part != plans.FlowQueryValue {
			return
		}
		v := &x.Facts.Raw
		if x.View != ragel.RawView {
			v = &x.Facts.Derived
		}
		if v.Terminal.Word.Hits == 0 {
			return
		}
		if !projector.TextTerminal(v) {
			rejected++
			return
		}
		admitted++
		if first.Bytes == 0 {
			first = *v
		}
		want, ok := x.Vector()
		if !ok {
			t.Fatal("admitted terminal lacks full action vector")
		}
		got, ok := projector.Project(x.Facts, x.View)
		if !ok || !got.Complete() {
			t.Fatal("admitted terminal incomplete")
		}
		for j, x := range want {
			if math.Float32bits(x) != math.Float32bits(got.Vector[j]) {
				t.Fatalf("word %d coordinate %d", admitted, j)
			}
		}
	}
	tab, alpha := fieldplan.IdentifierTable(), fieldplan.Alphabet()
	var req []byte
	flush := func() {
		if len(req) == 0 {
			return
		}
		req = append(req, " HTTP/1.1\r\n\r\n"...)
		if err := ss.ResetHTTP(plans.FlowRequest, 0, observe); err != nil {
			t.Fatal(err)
		}
		if n, err := ss.Feed(req, true); err != nil || n != len(req) {
			t.Fatalf("feed %d/%d %v", n, len(req), err)
		}
		req = req[:0]
	}
	for a := byte('a'); a <= 'z'; a++ {
		for b := byte('a'); b <= 'z'; b++ {
			for c := byte('a'); c <= 'z'; c++ {
				if tab[int(alpha[a])*fieldplan.IdentifierStride+int(alpha[b])]&(1<<alpha[c]) == 0 {
					continue
				}
				for n := 3; n <= 24; n++ {
					if len(req) == 0 {
						req = append(req, "GET /?"...)
					} else {
						req = append(req, '&')
					}
					req = append(req, 'k', '=', a, b, c)
					for j := 3; j < n; j++ {
						req = append(req, 'q')
					}
					if len(req) > 900 {
						flush()
					}
				}
			}
		}
	}
	flush()
	if admitted == 0 || rejected == 0 {
		t.Fatalf("admitted=%d rejected=%d", admitted, rejected)
	}
	for _, change := range []func(*ragel.ViewFacts){
		func(v *ragel.ViewFacts) { v.Status |= ragel.Truncated },
		func(v *ragel.ViewFacts) { v.Terminal.Rollup.Complete = false },
		func(v *ragel.ViewFacts) { v.Terminal.StatisticsOnly = true },
		func(v *ragel.ViewFacts) { v.Terminal.Rollup.Width++ },
		func(v *ragel.ViewFacts) { v.Terminal.Word.Whole = false },
		func(v *ragel.ViewFacts) { v.Terminal.Word.Hits = 1 },
		func(v *ragel.ViewFacts) { v.Words = 1 },
		func(v *ragel.ViewFacts) { v.Classes = 1 },
		func(v *ragel.ViewFacts) { v.Islands = 1 },
	} {
		v := first
		change(&v)
		if projector.TextTerminal(&v) {
			t.Error("invalidated proof admitted")
		}
	}
}
