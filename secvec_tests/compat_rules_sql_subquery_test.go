package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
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

func TestScalarSubqueryBoundaries(t *testing.T) {
	for _, expr := range []string{
		"(select 1)", "doc (select 1)", "(select 1) note", "see (SELECT 1) for details",
		"SELECT ((SELECT 37) + 1)", "  SeLeCt\t((select 7)+7)  ", "select((select 1)+1)",
		"note: (select 1) = 1", "7", "7 + 8", "1=1", "count(*)", "3 or (9 = 4)",
		"3 and (select 1) =", "3 and (select)", "3 and (select 1", "3 and (selector 1)",
		"(select * )=1", "(select sum(*1))>9", "exists(select 1 from)", "(select 2) in (1,)",
		"3 AND (SELECT 1)\n=1", "3 AND (SELECT 1) is not", "'(SELECT 1)'",
		"doc'||(select 7)||' note", "doc'||(select 7)||\"", "note (select qty from items)",
		strings.Repeat("(", 10) + "select 1" + strings.Repeat(")", 10) + "=1",
		strings.Repeat(" ", vecplan.MaxNumericView) + "(select 1)=1",
	} {
		if vecplan.SQLExpressions().EvalNestedSelectBytes([]byte(expr)) {
			t.Errorf("not a complete bound projection: %q", expr)
		}
	}
}
