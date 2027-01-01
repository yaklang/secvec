package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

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
