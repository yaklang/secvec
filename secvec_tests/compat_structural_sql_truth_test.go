//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestNumericLiteralTruth(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		truth secvec.SQLTruth
	}{
		{"9 AND 7=7", secvec.SQLTrue}, {"9 AND 007=7", secvec.SQLTrue}, {"9 AND 10 < 2", secvec.SQLFalse},
		{"9 AND 10>=9", secvec.SQLTrue}, {"9 OR 11<>11", secvec.SQLFalse},
		{"9 AND 184467440737095516160>184467440737095516159", secvec.SQLTrue},
		{"9 AND 1=NULL", secvec.SQLNull}, {"9 AND NULL=NULL", secvec.SQLNull}, {"9 AND 1 IS NULL", secvec.SQLFalse},
		{"9 AND 1 IS NOT NULL", secvec.SQLTrue}, {"9 AND 1='1'", secvec.SQLUnresolved},
		{"9 AND NULL IS NULL", secvec.SQLTrue}, {"9 AND NULL IS NOT NULL", secvec.SQLFalse},
		{"9 AND 007 IS DISTINCT FROM 7", secvec.SQLFalse}, {"9 AND 4 IS NOT DISTINCT FROM NULL", secvec.SQLFalse},
		{"9 AND 1 IS NOT 1", secvec.SQLUnresolved}, {"9 AND 7 != 07", secvec.SQLFalse},
		{"quantity=4", secvec.SQLUnresolved}, {"9 AND price<100", secvec.SQLUnresolved},
	} {
		var rel secvec.SQLRelationProjection
		_, err := m.DetectPayloadWithStructure([]byte(tc.input), ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, SQLRelations: true}, func(p secvec.PayloadStructure) { rel = p.Structure.SQLRelations })
		if err != nil || rel.Retained != 1 {
			t.Errorf("%q: retained %d, err %v", tc.input, rel.Retained, err)
			continue
		}
		x := rel.Evidence[0]
		if got := x.ConstantTruth([]byte(tc.input)); got != tc.truth {
			t.Errorf("%q: got %d want %d; %+v", tc.input, got, tc.truth, x)
		}
		if x.ConstantTruth(nil) != secvec.SQLUnresolved {
			t.Error("accepted an absent source")
		}
		changed := []byte(tc.input)
		changed[x.RawOperator[0]] = '?'
		if x.ConstantTruth(changed) != secvec.SQLUnresolved {
			t.Error("accepted a different operator")
		}
	}
}
