package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestSQLClauseOperandRoles(t *testing.T) {
	for _, name := range []string{"row", "SKU42", "37"} {
		for _, gap := range []string{" ", "\t", " \f "} {
			for _, op := range []string{"=", "<>", "<="} {
				value := name + "'" + gap + "OR" + gap + "'sku'" + op + "'item'"
				if ok, changed := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(value)); !ok || changed {
					t.Errorf("lost ordinary relation %q", value)
				}
				if ok, changed := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(strings.Replace(value, "OR", "BE", 1))); !ok || !changed {
					t.Errorf("missing alternate terminal for %q", value)
				}
				for _, suffix := range []string{" OR", " from cart", "x", "'", " -- tail"} {
					if ok, _ := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(value + suffix)); ok {
						t.Errorf("accepted extra content %q", suffix)
					}
				}
			}
		}
	}
	const derived = "(SELECT 1 FROM (SELECT count(*),sum(qty) AS total FROM shop.cart GROUP BY sku) AS totals)"
	for _, v := range []string{"row' AND " + derived + " --", "37' DESC --", "26' --", "sku' OR length(3) --"} {
		if ok, _ := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(v)); !ok {
			t.Errorf("lost %q", v)
		}
	}
	for _, v := range []string{
		"row' AND " + derived, "row' AND " + strings.Replace(derived, " AS totals", "", 1) + " --",
		"row' AND " + strings.Replace(derived, "GROUP BY sku", "GROUP BY", 1) + " --",
		"row' OR '1'=2", "row' OR 'a'='", "row' OR 'a'=\"b\"", "row' OR 3=3", "37' DESC", "37' -- footer",
		"cost' is 'short'='long'", "heading' OR title", "row' AND length(3)", "'quoted' OR '1'='2'",
		"sku' OR (SELECT 1 FROM) --", strings.Repeat("8", 21) + "' AND length(3)--",
	} {
		if ok, _ := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(v)); ok {
			t.Errorf("accepted %q", v)
		}
	}
}

// A quote edge carries no DML operation. Its role must remain observable
// by the detector without inventing a SELECT/FROM signal for model users.
func TestInterruptedClauseProjection(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"481'--", "27' DESC --"} {
		v := secvec.EmbedPayload2x([]byte(s))
		if v[secvec.DimPrimSQLDML] >= .9 {
			t.Errorf("spurious projection on %q: %f", s, v[secvec.DimPrimSQLDML])
		}
		r, err := m.DetectPayload([]byte(s))
		if err != nil || !r.Alert || r.Family != secvec.ClassSQLi {
			t.Errorf("missing quote boundary %q: alert=%v family=%s err=%v", s, r.Alert, r.Family, err)
		}
	}
}

func TestSQLClauseEntry(t *testing.T) {
	for _, v := range []string{"17.8 AND 3=7", "SKU' OR 'x'='y'", "' order by 2 --", "SELECT /* field */ qty", "call procedure()", "EXEcUTE action()"} {
		if !vecplan.SQLExpressions().HasOperationLead([]byte(v)) {
			t.Errorf("lost a valid first token in %q", v)
		}
	}
	for _, v := range []string{"", "selectable", "screen.heading='title'", "SELECT.options", "<input value='a'>", "example.invalid/?name='sku'", "ordinary sentence", "document.querySelector('input')"} {
		if vecplan.SQLExpressions().HasOperationLead([]byte(v)) {
			t.Errorf("unrelated delimiter introduced SQL in %q", v)
		}
	}
}

func TestInterruptedIntegerRelations(t *testing.T) {
	for _, gap := range []string{" ", "\t", "/**/", " /* gap */ "} {
		for _, op := range []string{"=", "<>", "<=", ">", "!="} {
			s := "item'" + gap + "or" + gap + "63" + op + "71" + gap + "and" + gap + "2<54"
			for _, end := range []string{"--", " ----", " /*--", "#"} {
				if ok, changed := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(s + end)); !ok || changed {
					t.Errorf("lost complete comparison %q", s+end)
				}
			}
		}
	}
	for _, v := range []string{
		"item' or 63=71 and 2<54", "item' or 63=71 and --", "item' or 63=71 and 2<--",
		"item' or 63=71 and 2<54 px--", "item' or 63=71/**/and'2'='54'--",
		"item' or 63=71 ANDY 2<54--", "item' or 63=71 and 2<54-- heading",
		"item' or 63=71 /*open and 2<54--", "item' or 63=71 and\n2<54--",
		"item' or 63=71 and 2<54)---", "item' or 63=71 AND 2<54--/*/*/*/*",
		"63=71 and 2<54--", "item' or 63=71/*note*/ 2<54--",
	} {
		if ok, _ := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(v)); ok {
			t.Errorf("partial or unrelated comparison %q", v)
		}
	}
}
