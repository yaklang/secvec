//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"math"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestSQLRelationProjection(t *testing.T) {
	const text = "SELECT x=1 FROM records WHERE id=? AND city='green' OR flag=2"
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, enc := range []ragel.FieldEncoding{ragel.FieldIdentity, ragel.FieldPercent} {
			raw := text
			want := secvec.StructureRaw
			if enc == ragel.FieldPercent {
				raw = strings.ReplaceAll(url.PathEscape(raw), "=", "%3D")
				want = secvec.StructureField
			}
			base, err := m.DetectPayload([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			var p secvec.StructureProjection
			got, err := m.DetectPayloadWithStructure([]byte(raw), ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, Field: enc, SQLRelations: true}, func(v secvec.PayloadStructure) { p = v.Structure })
			if err != nil || !reflect.DeepEqual(base, got) {
				t.Fatal("verdict drift", err)
			}
			v := p.SQLRelations
			if !v.Enabled || v.View != want || v.Retained != 2 || v.Omitted != 2 {
				t.Fatalf("accounting %+v", v)
			}
			a, b := v.Evidence[0], v.Evidence[1]
			cut := func(span [2]uint32) string { return raw[span[0]:span[1]] }
			op := "="
			if enc == ragel.FieldPercent {
				op = "%3D"
			}
			if int(b.Comparison.Previous) != int(a.Index) || cut(a.RawLeft) != "id" || cut(b.RawLink) != "AND" || cut(b.RawOperator) != op || cut(b.RawLeft) != "city" {
				t.Fatalf("incorrect relation %+v", v)
			}
		}
	}
}

func TestSQLFlowProjection(t *testing.T) {
	names := secvec.SQLFlowFeatureNames()
	seen := make(map[string]bool)
	for _, name := range names {
		if seen[name] || name == "" {
			t.Fatal("invalid coordinate", name)
		}
		seen[name] = true
	}
	if len(names) != len(secvec.SQLFlowVector{}) || secvec.SQLFlowVersion != "secvec.structure.sql-flow.v1" {
		t.Fatal("schema")
	}
	const text = "SELECT avg(price), sum(items) AS total FROM orders"
	escaped := url.PathEscape(text)
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			raw   string
			field ragel.FieldEncoding
			view  secvec.StructureTrack
			gain  int
		}{
			{text, ragel.FieldIdentity, secvec.StructureRaw, -1},
			{escaped, ragel.FieldPercent, secvec.StructureField, 21},
			{escaped, ragel.FieldIdentity, secvec.StructureRaw, 29},
		} {
			raw := []byte(tc.raw)
			ref, err := m.DetectPayload(raw)
			if err != nil {
				t.Fatal(err)
			}
			var p secvec.StructureProjection
			got, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, Field: tc.field}, func(x secvec.PayloadStructure) { p = x.Structure })
			if err != nil || !reflect.DeepEqual(got, ref) || got.Segments != 1 {
				t.Fatal("payload compatibility", err)
			}
			before := p
			v := p.SQLFlow()
			if p != before || p.FieldView() != tc.view || p.Limited() {
				t.Fatal("invalid view", tc.view, p.FieldView())
			}
			for i, x := range v {
				if x < 0 || x > 1 || math.IsNaN(float64(x)) {
					t.Fatal(i, x)
				}
			}
			if tc.gain >= 0 && (v[tc.gain] != 1 || v[tc.gain+1] != 0 || v[tc.gain+2] != 1) {
				t.Fatal("gain", tc.gain, v)
			}
			if tc.gain == 29 {
				if v[4] != 0 || v[9] != 0 || v[14] != 0 {
					t.Fatal("heuristic replaced field", v)
				}
			} else {
				q := p.Tracks[tc.view].SQL
				if q.Calls != 2 || q.Arguments != 2 || q.Flow.SourcedComputations != 2 || q.Flow.ProjectedCalls != 2 || q.Flow.ColumnCalls != 2 || v[4] != .5 || v[9] != 1 || v[10] != 1 {
					t.Fatal(q, v)
				}
				if v[31] != 0 {
					t.Fatal("false change", v)
				}
			}
		}
	}
}

func TestSQLComparisonProjection(t *testing.T) {
	seen := make(map[string]bool)
	for _, name := range secvec.SQLComparisonFeatureNames() {
		if name == "" || seen[name] {
			t.Fatal("invalid comparison coordinate", name)
		}
		seen[name] = true
	}
	if len(seen) != len(secvec.SQLComparisonVector{}) || secvec.SQLComparisonVersion != "secvec.structure.sql-comparison.v1" {
		t.Fatal("comparison schema")
	}
	const query = "SELECT price FROM stock WHERE cost<5 AND code=?"
	for _, factory := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := factory()
		if err != nil {
			t.Fatal(err)
		}
		for _, enc := range []ragel.FieldEncoding{ragel.FieldIdentity, ragel.FieldPercent} {
			raw := []byte(query)
			if enc == ragel.FieldPercent {
				raw = []byte(strings.ReplaceAll(url.QueryEscape(query), "+", "%20"))
			}
			base, err := m.DetectPayload(raw)
			if err != nil {
				t.Fatal(err)
			}
			var p secvec.StructureProjection
			got, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, Field: enc}, func(seg secvec.PayloadStructure) { p = seg.Structure })
			if err != nil || !reflect.DeepEqual(base, got) {
				t.Fatal("projection changed legacy decision", err)
			}
			view := p.FieldView()
			v := p.SQLComparisons()
			c := p.Tracks[view].SQL.Pairs
			if c.ColumnValues != 1 || c.ColumnParameters != 1 || c.Scoped != 2 || c.Linked != 1 || v[6] != .5 || v[8] != 1 || v[10] != 1 || v[11] != .5 || v[12] != 1 || v[15] != 0 {
				t.Fatal(enc, view, c, v)
			}
			if enc == ragel.FieldPercent && (view != secvec.StructureField || v[14] != 1 || v[16] != 1 || v[18] != 1 || v[23] != 1) {
				t.Fatal("missing field delta", v)
			}
			if n := testing.AllocsPerRun(100, func() { _ = p.SQLComparisons() }); n != 0 {
				t.Fatal("comparison projection allocated", n)
			}
		}
	}
}
