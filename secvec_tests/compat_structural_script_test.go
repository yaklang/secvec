//go:build secvec_accuracy_wip

package secvec_tests

import (
	"math"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestScriptProjection(t *testing.T) {
	const src = `book.render(lookup("title"), "label", [1,2], 42);`
	names := map[string]bool{}
	for _, name := range secvec.ScriptFeatureNames() {
		if name == "" || names[name] {
			t.Fatal("invalid name", name)
		}
		names[name] = true
	}
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		model, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, escaped := range []bool{false, true} {
			o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Sequence: true, Footprint: true, HTMLAttributes: true, SQLRelations: true, MarkupRelations: true}
			s := src
			if escaped {
				o.Field = ragel.FieldPercent
				s = url.PathEscape(src)
			}
			var old, got secvec.StructureProjection
			prev, err := model.DetectPayloadWithStructure([]byte(s), o, func(p secvec.PayloadStructure) { old = p.Structure })
			if err != nil || old.Script != (secvec.ScriptVector{}) {
				t.Fatal("enabled implicitly", err)
			}
			o.JavaScriptRelations = true
			result, err := model.DetectPayloadWithStructure([]byte(s), o, func(p secvec.PayloadStructure) { got = p.Structure })
			if err != nil || !reflect.DeepEqual(prev, result) {
				t.Fatal("decision drift", err)
			}
			m := got.Script
			got.Script = secvec.ScriptVector{}
			if !reflect.DeepEqual(old, got) {
				t.Fatal("other structures changed")
			}
			for i, n := range m {
				if !(n >= 0 && n <= 1) {
					t.Fatal(i, n)
				}
			}
			at := 0
			if escaped {
				if m[7] != 0 || got.FieldView() != secvec.StructureField {
					t.Fatal("raw/field confusion")
				}
				at = secvec.ScriptWidth
			}
			v := m[at : at+secvec.ScriptWidth]
			if v[0] != 1 || v[1] != 0 || v[6] != 0 || v[7] != .5 || v[8] != 1 || v[11] != .5 || v[14] != .5 ||
				v[19] != expectedStructureCount(5) || v[21] != .4 || v[22] != .2 || v[23] != .2 || v[28] != .2 ||
				v[30] != .5 || v[31] != .5 || v[32] != 1 || v[33] <= v[34] || v[34] != .25 || v[35] != .25 ||
				v[36] >= v[37] || v[38] == 0 || v[39] != 0 || v[secvec.ScriptViewWidth] != 0 {
				t.Fatal("lost roles", escaped, v)
			}
		}
	}
}

func TestScriptViews(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	project := func(src string, limit int) secvec.ScriptVector {
		t.Helper()
		var out secvec.ScriptVector
		o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, HTMLAttributes: true, JavaScriptRelations: true, MaxBytes: limit}
		if _, err := m.DetectPayloadWithStructure([]byte(src), o, func(p secvec.PayloadStructure) { out = p.Structure.Script }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	v := project(`<main><a onclick="show(2)">go</a><script>draw(3)</script></main>`, 0)
	if v[7] != .5 || v[15] != 1 || v[16] != .5 || v[secvec.ScriptViewWidth] != 0 {
		t.Fatal("embedded context", v[:secvec.ScriptWidth])
	}
	v = project(`const p = match(/(a|b)[/]+\/part/gi, list.length / 3); /book/.test(name);`, 0)
	alt := v[secvec.ScriptViewWidth:secvec.ScriptWidth]
	if alt[0] != 1 || alt[18] != .5 || alt[29] != float32(1)/3 || v[18] != 0 {
		t.Fatal("pattern interpretation", v[:secvec.ScriptWidth])
	}
	v = project(`/* type: list<Item> */ render(view(42))`, 0)
	if v[secvec.ScriptViewWidth+7] != .5 || v[secvec.ScriptViewWidth+14] != .5 {
		t.Fatal("missing script view", v[:secvec.ScriptWidth])
	}
	v = project("f(); g();                    h();", 0)
	// Opening parentheses end at 2, 7 and 31. All three pairs contribute
	// to the distance. Only the two adjacent gaps contribute to the SD.
	if v[36] != 1.0/33 || v[37] != 31.0/33 || math.Abs(float64(v[38])-58.0/99) > 1e-6 || v[39] != 9.5/33 {
		t.Fatal("distances", v[:secvec.ScriptWidth])
	}
	v = project(strings.Repeat("f(x);", ragel.MaxJavaScriptInvocations+1), 0)
	if v[6] != 1 || v[1] != 0 || v[7] != expectedStructureCount(ragel.MaxJavaScriptInvocations+1) {
		t.Fatal("lost counts after cap", v[:secvec.ScriptWidth])
	}
	v = project("make(1, two, three)", 8)
	if v[1] != 1 || v[6] != 0 {
		t.Fatal("scan and evidence limits confused", v[:secvec.ScriptWidth])
	}
}
