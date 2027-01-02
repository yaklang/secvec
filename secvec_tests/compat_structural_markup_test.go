//go:build secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
)

func TestMarkupVector(t *testing.T) {
	const doc = `<section>start<p>alpha</p>  <p style="color:blue">beta</p><br>end</section>`
	names := make(map[string]bool)
	for _, n := range secvec.MarkupFeatureNames() {
		if n == "" || names[n] {
			t.Fatal("bad feature name", n)
		}
		names[n] = true
	}
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, quoted := range []bool{false, true} {
			q := doc
			o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Sequence: true, HTMLAttributes: true, Footprint: true}
			if quoted {
				q = url.PathEscape(doc)
				o.Field = ragel.FieldPercent
			}
			var old, now secvec.StructureProjection
			ref, err := m.DetectPayloadWithStructure([]byte(q), o, func(p secvec.PayloadStructure) { old = p.Structure })
			if err != nil || old.Markup != (secvec.MarkupVector{}) {
				t.Fatal("implicitly enabled", err)
			}
			o.MarkupRelations = true
			got, err := m.DetectPayloadWithStructure([]byte(q), o, func(p secvec.PayloadStructure) { now = p.Structure })
			if err != nil || !reflect.DeepEqual(ref, got) {
				t.Fatal("changed payload decision", err)
			}
			v := now.Markup
			now.Markup = secvec.MarkupVector{}
			if !reflect.DeepEqual(now, old) {
				t.Fatal("changed syntax or lexical observations")
			}
			for j, h := range v {
				if !(h >= 0 && h <= 1) {
					t.Fatal("feature", j, h)
				}
			}
			at := 0
			if quoted {
				if v[4] != 0 || now.FieldView() != secvec.StructureField {
					t.Fatal("joined field with raw observation")
				}
				at = secvec.MarkupWidth
			}
			u := v[at : at+secvec.MarkupWidth]
			if u[0] != 1 || u[1] != 0 || u[2] != 1 || u[3] != 0 || u[4] != expectedStructureCount(4) || u[5] != 1 || u[6] != .25 || u[9] != .25 ||
				u[11] != .25 || u[13] != .5 || u[14] != .5 || u[15] != .25 || u[16] != .75 || u[22] != .25 || u[24] != .25 || u[29] != 0 ||
				u[31] == 0 || u[32] != .5 || u[33] != 1/float32(len(doc)) || u[34] != u[33] {
				t.Fatalf("invalid containment %t %+v", quoted, u)
			}
		}
	}
}

func TestMarkupStatusAndDistance(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 8} {
		var v secvec.MarkupVector
		_, err = m.DetectPayloadWithStructure([]byte("<x><y>text</y></x>"), ragel.SyntaxOptions{Languages: ragel.SyntaxXML, MarkupRelations: true, MaxBytes: n}, func(p secvec.PayloadStructure) { v = p.Structure.Markup })
		if err != nil || v[0] != 1 || v[3] != 1 || v[2] != 0 || (v[1] == 1) != (n != 0) || (v[5] == 1) != (n == 0) {
			t.Fatal("invalid XML status", v[:secvec.MarkupWidth], err)
		}
	}
	for _, test := range []struct {
		d    ragel.MarkupDistance
		n    uint32
		want [3]float32
	}{
		{ragel.MarkupDistance{}, 0, [3]float32{}},
		{ragel.MarkupDistance{Count: 2, Adjacent: 1, Sum: 4, Squares: 16}, 8, [3]float32{.5, .25, .25}},
		{ragel.MarkupDistance{Count: 1, Sum: 10, Squares: 100}, 10, [3]float32{0, 1, 0}},
	} {
		var v [3]float32
		v = projector.MarkupMoments(test.d, test.n)
		if test.want != v {
			t.Fatal("edge moments", v)
		}
	}
}
