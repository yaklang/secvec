package secvec_tests

import (
	"math"
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestSequenceProjection(t *testing.T) {
	seen := make(map[string]bool)
	for _, name := range secvec.SequenceFeatureNames() {
		if name == "" || seen[name] {
			t.Fatalf("invalid name %q", name)
		}
		seen[name] = true
	}
	for _, build := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		model, err := build()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"42", "select title from books where id = 1", url.QueryEscape("select title from books where id = 1"), "data%20and%20more%2", `{"a":"field","b":[1,2,3]}`, "多语言 = v(9)"} {
			var old, next secvec.StructureProjection
			opt := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: ragel.FieldPercent, IncludeBase64: true}
			a, err := model.DetectPayloadWithStructure([]byte(raw), opt, func(v secvec.PayloadStructure) { old = v.Structure })
			if err != nil || old.Sequence != (secvec.SequenceVector{}) {
				t.Fatal("default", err)
			}
			opt.Sequence = true
			b, err := model.DetectPayloadWithStructure([]byte(raw), opt, func(v secvec.PayloadStructure) { next = v.Structure })
			if err != nil || !reflect.DeepEqual(a, b) {
				t.Fatal("changed decision", err)
			}
			q := next.Sequence
			next.Sequence = secvec.SequenceVector{}
			if old != next {
				t.Fatal("changed other projections")
			}
			if q[92] != 1 || q[81] != 1 {
				t.Fatal("missing raw observation", raw, q[92], q[81])
			}
			for i, x := range q {
				if !(x >= 0 && x <= 1) {
					t.Fatal(raw, i, x)
				}
			}
			if next.Primary == secvec.StructureRaw && !reflect.DeepEqual(q[0:32], q[32:64]) {
				t.Fatal("raw differs from itself")
			}
			if next.FieldView() == secvec.StructureField {
				if q[93] != 1 || q[64]+q[65]+q[66]+q[67] == 0 {
					t.Fatal("missing field delta", raw, q)
				}
			} else if q[93] != 0 {
				t.Fatal("invalid field promoted", raw)
			}
		}
	}
}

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
