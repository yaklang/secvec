//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
	"net/url"
	"strings"
	"testing"
)

func TestScalarSubqueryEvidence(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	for _, expr := range []string{
		"3 AND (SELECT 71) IS FALSE", "8 or (select 41) is not null",
		"0=(SELECT 2 FROM inventory)", "EXISTS( SELECT * FROM inventory )",
		"((SELECT 2))=(SELECT 3)", "4 AND (SELECT 7) NOT IN (2,4)",
		"((SELECT 37) + 1) > 7", "selectivity((SELECT 37) + 1)",
		"(SELECT 8 LIMIT 1)", "8 in (select 7)", "(SELECT min(qty) FROM stock)>3",
		"2 + (SELECT 4) > 6", "42\tAND (SELECT 04) NOT BETWEEN 0 AND 2",
		"concat('a',(select 5))", "a'||(SELECT 6)||'",
	} {
		raw := []byte(expr)
		if !vecplan.SQLExpressions().EvalNestedSelectBytes(raw) {
			t.Errorf("%q: missing structure", expr)
			continue
		}
		r, err := m.DetectPayload(raw)
		if err != nil || r.Incomplete || !r.Alert || r.Family != secvec.ClassSQLi || !r.Evidence.Localized ||
			r.Evidence.ByteStart != 0 || r.Evidence.ByteEnd != len(raw) || r.Evidence.DominantChain != "scalar_subquery" {
			t.Errorf("%q: evidence=%+v family=%s err=%v", expr, r.Evidence, r.Family, err)
		}
		v := secvec.EmbedPayload2x(raw)
		if v[secvec.DimPrimSQLDML] < .8 || v[secvec.Dim2xSuppressProse] != 0 || v.ToPVec() != secvec.EmbedPayload(raw) {
			t.Errorf("%q: DML=%g prose=%g", expr, v[secvec.DimPrimSQLDML], v[secvec.Dim2xSuppressProse])
		}
		if p := chain.PayloadChain.RunVec2x(v).Final; !p.IsAttack || p.Label != secvec.ClassSQLi || p.AlertCredibility() < .8 {
			t.Errorf("%q: %s credibility %g", expr, p.Label, p.AlertCredibility())
		}
	}
	b := []byte(strings.ReplaceAll(url.QueryEscape("3 and (select 9) is false"), "+", "%20"))
	r, err := m.DetectPayload(b)
	if err != nil || !r.Alert || r.Evidence.DominantChain != "scalar_subquery" || !r.Evidence.Decoded || r.Evidence.ByteEnd != len(b) {
		t.Errorf("source mapping: %+v %v", r.Evidence, err)
	}
}
