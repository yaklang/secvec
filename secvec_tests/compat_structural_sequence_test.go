package secvec_tests

import (
	"math"

	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestSequenceDistance(t *testing.T) {
	var a, b ragel.SyntaxTransitions
	if x, y := secvec.TransitionDistance(a, b); x+y != 0 {
		t.Fatal(x, y)
	}
	a.Counts[0], a.Counts[1] = 1, 3
	a.Pairs[1][0] = 1
	if x, y := secvec.TransitionDistance(a, b); x != 1 || y != 1 {
		t.Fatal(x, y)
	}
	b.Counts[0], b.Counts[1] = 2, 2
	b.Pairs[0][1] = 1
	if x, y := secvec.TransitionDistance(a, b); x != .25 || y != 1 {
		t.Fatal(x, y)
	}
	b = a
	b.Counts[0], b.Counts[1], b.Pairs[1][0] = 4, 12, 4
	if x, y := secvec.TransitionDistance(a, b); x+y != 0 {
		t.Fatal(x, y)
	}
	q := ragel.SyntaxSequence{}
	q.Tokens = a
	q.Roles = b
	projection, ok := secvec.ProjectInterpretation(ragel.FieldView{Summary: &ragel.SyntaxSummary{Tokens: 4, Events: 16}, Profile: &ragel.FieldProfile{}, Sequence: &q})
	if !ok {
		t.Fatal("sequence projection")
	}
	v := projection.Vector[48:80]
	if math.Abs(float64(v[16])-.8112781244591328/3) > 1e-6 || v[18] != 0 || v[23] != 1 {
		t.Fatal(v)
	}
}
