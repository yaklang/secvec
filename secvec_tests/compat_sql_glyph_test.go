package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestNumericPredicateProjectionAcrossScripts(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var worker secvec.PayloadWorker
	defer worker.Close()
	for _, s := range []string{
		"42 AND 39>33", "42\u0081AND\u008139>33", "42\u202fAND\u202f39>33", "42\u1680AND\u168039>33",
		"４２　ＡＮＤ　３９＞３３", "42\u00a0AND\u00a039>33", "42 𝐀𝐍𝐃 39>33", "𝟒𝟐 AND 𝟑𝟗>𝟑𝟑",
		"42 AND 39﹥33", "42 AND 39>33",
	} {
		v := secvec.EmbedPayload2xString(s)
		if v[secvec.DimPrimTautology] < .8 || v[secvec.DimPrimSQLDML] > .2 || secvec.NumericSQLScoringView(s) != "42 AND 39>33" {
			t.Errorf("projection %q predicate %.2f DML %.2f view %q", s, v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML], secvec.NumericSQLScoringView(s))
		}
		r, err := worker.Detect(model, []byte(s))
		if err != nil || !r.Alert || r.Family != secvec.ClassSQLi || !r.Evidence.Localized || r.Evidence.ByteStart != 0 || r.Evidence.ByteEnd != len(s) ||
			r.Evidence.Decoded != (s != "42 AND 39>33") || r.Evidence.DominantChain != "numeric_predicate" {
			t.Errorf("classification %q error %v family %s evidence %+v", s, err, r.Family, r.Evidence)
		}
	}
	for _, s := range []string{"１２　ＯＲＤＥＲ　ＢＹ　３", "12 ORDER BY 3"} {
		v := secvec.EmbedPayload2xString(s)
		if v[secvec.DimPrimTautology] > .2 || v[secvec.DimPrimSQLDML] < .8 {
			t.Errorf("ordinal roles %q", s)
		}
	}
}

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
