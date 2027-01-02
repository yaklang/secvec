package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestSQLGlyphIsolation(t *testing.T) {
	for _, s := range []string{"４２＋８＝５０", "２０\u202fAND\u202f４６＞４５ kg", "数值 42 AND 39>33", "𝐀𝐁𝐂 5",
		"42\x81AND\x8139>33", "42\u0081AND\u008139>", "42 A\u0081ND 39>33", "42 AND 3\u00819>33", "42\u0081AND\u008139>33\u0081",
		"42\u0081AND\u008139>33" + strings.Repeat(" ", vecplan.MaxNumericView),
	} {
		if vecplan.SQLExpressions().EvalFoldedRoleBytes([]byte(s)) != ragel.SQLRoleNone || secvec.NumericSQLScoringView(s) != s {
			t.Errorf("partial or untyped input %q", s)
		}
	}
}
