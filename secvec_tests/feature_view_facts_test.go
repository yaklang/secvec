//go:build secvec_accuracy_wip

package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
)

func TestDetachedViewInputs(t *testing.T) {
	model, err := sv.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var snap sv.StructureObservation
	ws := new(sv.PayloadViewWorkspace)
	var empty sv.StructureFacts
	if _, ok := empty.VisitViewVectors(ws, nil); ok {
		t.Fatal("unobserved facts bound a view")
	}
	for _, grid := range []bool{false, true} {
		for _, original := range []string{"plain words", "red%2520sky", "a%20b+c", "a%2", "a&amp;b", "Ymx1ZQ==", "x\\u0020y"} {
			var lex sv.PVec2x
			var want sv.PayloadInterpretations
			opts := sv.PayloadRankInterpretationOptions(grid)
			_, err := model.DetectPayloadWithInterpretations([]byte(original), opts, func(p sv.PayloadInterpretation) {
				lex = p.Lexical
				want[p.Encoding] = p.Interpretation
			})
			if err != nil {
				t.Fatal(err)
			}
			data := []byte(original)
			var delivered int
			_, err = model.DetectPayloadViewFacts(data, grid, func(f sv.StructureFacts) {
				delivered++
				if !snap.Capture(f) {
					t.Fatal("cannot detach rank inputs")
				}
			})
			if err != nil || delivered != 1 {
				t.Fatalf("single input count %d err %v", delivered, err)
			}
			clear(data)
			_, err = model.DetectPayloadViewFacts([]byte("next+field%20here"), !grid, func(sv.StructureFacts) {})
			if err != nil {
				t.Fatal(err)
			}
			candidates, ends := want.Alternatives()
			f := snap.Facts()
			var seen ragel.FieldSet
			q, ok := f.VisitViewVectors(ws, func(mode ragel.FieldEncoding, x sv.PayloadViewVector) {
				if mode == 0 || seen&(1<<mode) != 0 {
					t.Fatalf("wrong candidate order %d", mode)
				}
				seen |= 1 << mode
				var gold sv.PayloadViewVector
				copy(gold[:88], lex[:88])
				copy(gold[88:], want[mode].Vector[:])
				copy(gold[88+384:], want[0].Vector[:])
				for i := range x {
					if math.Float32bits(x[i]) != math.Float32bits(gold[i]) {
						t.Fatalf("grid %t mode %d d%d", grid, mode, i)
					}
				}
			})
			if !ok || q.Grid != grid || q.Limited != 0 || q.Candidates != candidates || q.Terminal != ends || seen != candidates {
				t.Fatalf("status %+v ok=%t seen=%x expected %x/%x", q, ok, seen, candidates, ends)
			}
			if n := testing.AllocsPerRun(12, func() {
				if _, ok := f.VisitViewVectors(ws, func(ragel.FieldEncoding, sv.PayloadViewVector) {}); !ok {
					panic("missing snapshot")
				}
			}); n != 0 {
				t.Fatalf("%g allocations per detached projection", n)
			}
		}
	}
	if _, err := model.DetectPayloadViewFacts([]byte("x"), false, nil); err == nil {
		t.Fatal("accepted missing observer")
	}
	_, err = model.DetectPayloadViewFacts(make([]byte, 1<<16), true, func(sv.StructureFacts) { t.Fatal("ranked fragments as a whole value") })
	if err != nil {
		t.Fatal(err)
	}
}
