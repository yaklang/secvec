package secvec

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestSQLRoleVector(t *testing.T) {
	names := map[string]bool{}
	for _, k := range SQLRoleFeatureNames() {
		if k == "" || names[k] {
			t.Fatal("missing or duplicate SQL role", k)
		}
		names[k] = true
	}
	const sql = "SELECT item FROM stock WHERE price>=3.25 AND available=true OR size=2"
	for _, get := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := get()
		if err != nil {
			t.Fatal(err)
		}
		for _, enc := range []ragel.FieldEncoding{ragel.FieldIdentity, ragel.FieldForm} {
			raw := []byte(sql)
			if enc == ragel.FieldForm {
				raw = []byte(url.QueryEscape(sql))
			}
			opt := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Sequence: true, Field: enc, MarkupRelations: true}
			var old, now StructureProjection
			a, err := m.DetectPayloadWithStructure(raw, opt, func(p PayloadStructure) { old = p.Structure })
			if err != nil || old.SQLRoles != (SQLRoleVector{}) {
				t.Fatal("implicit SQL roles", err)
			}
			opt.SQLRelations = true
			b, err := m.DetectPayloadWithStructure(raw, opt, func(p PayloadStructure) { now = p.Structure })
			if err != nil || !reflect.DeepEqual(a, b) || !now.SQLRelations.Enabled {
				t.Fatal("payload result drift", err)
			}
			w := now.SQLRoles
			for i, x := range w {
				if !(x >= 0 && x <= 1) {
					t.Fatal(i, x)
				}
			}
			offset := int(now.SQLRelations.View) * SQLRoleWidth
			if enc == ragel.FieldForm && (offset != SQLRoleWidth || w[16] != 0) {
				t.Fatal("form and wire conflated", w)
			}
			v := w[offset : offset+SQLRoleWidth]
			for _, i := range []int{0, 1, 2, 9, 16, 20, 21, 25, 32, 35, 38} {
				if v[i] != 1 {
					t.Fatalf("missing role %d: %v", i, v)
				}
			}
			if v[33] != 0 || v[34] != 0 || v[36] != float32(1)/3 || v[37] != v[36] ||
				v[23] != float32(len("available=true"))/float32(len(sql)) ||
				v[43] != float32(strings.Index(sql, "price"))/float32(len(sql)) {
				t.Fatal("wrong geometry", v)
			}
			now.SQLRoles = SQLRoleVector{}
			now.SQLRelations = SQLRelationProjection{}
			if !reflect.DeepEqual(now, old) {
				t.Fatal("changed other observations")
			}
		}
	}
}

func TestSQLRolesOmissions(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const k = ragel.MaxSyntaxEvidence
	raw := []byte("WHERE " + strings.Repeat("x=3 OR ", k) + "amount  >=    100.25")
	for _, bound := range []int{0, 17} {
		var p StructureProjection
		_, err = m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, SQLRelations: true, MaxBytes: bound}, func(q PayloadStructure) { p = q.Structure })
		if err != nil {
			t.Fatal(err)
		}
		v := p.SQLRoles[:SQLRoleWidth]
		if v[32] != 1 || (v[33] != 0) != (bound > 0) {
			t.Fatal("limit", v)
		}
		if bound == 0 && (v[23] != float32(len("amount  >=    100.25"))/float32(len(raw)) ||
			v[34] != float32(1)/(k+1) || v[35] != 1 || v[37] != float32(k)/(k+1) || v[41] != 4/float32(len(raw))) {
			t.Fatal("evidence capacity changed aggregate features", v)
		}
	}
}
