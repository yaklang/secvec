//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"net/url"
	"reflect"
	"testing"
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
