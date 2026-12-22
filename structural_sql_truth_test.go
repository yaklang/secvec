package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestNumericLiteralTruth(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		truth SQLTruth
	}{
		{"9 AND 7=7", SQLTrue}, {"9 AND 007=7", SQLTrue}, {"9 AND 10 < 2", SQLFalse},
		{"9 AND 10>=9", SQLTrue}, {"9 OR 11<>11", SQLFalse},
		{"9 AND 184467440737095516160>184467440737095516159", SQLTrue},
		{"9 AND 1=NULL", SQLNull}, {"9 AND NULL=NULL", SQLNull}, {"9 AND 1 IS NULL", SQLFalse},
		{"9 AND 1 IS NOT NULL", SQLTrue}, {"9 AND 1='1'", SQLUnresolved},
		{"9 AND NULL IS NULL", SQLTrue}, {"9 AND NULL IS NOT NULL", SQLFalse},
		{"9 AND 007 IS DISTINCT FROM 7", SQLFalse}, {"9 AND 4 IS NOT DISTINCT FROM NULL", SQLFalse},
		{"9 AND 1 IS NOT 1", SQLUnresolved}, {"9 AND 7 != 07", SQLFalse},
		{"quantity=4", SQLUnresolved}, {"9 AND price<100", SQLUnresolved},
	} {
		var rel SQLRelationProjection
		_, err := m.DetectPayloadWithStructure([]byte(tc.input), ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, SQLRelations: true}, func(p PayloadStructure) { rel = p.Structure.SQLRelations })
		if err != nil || rel.Retained != 1 {
			t.Errorf("%q: retained %d, err %v", tc.input, rel.Retained, err)
			continue
		}
		x := rel.Evidence[0]
		if got := x.ConstantTruth([]byte(tc.input)); got != tc.truth {
			t.Errorf("%q: got %d want %d; %+v", tc.input, got, tc.truth, x)
		}
		if x.ConstantTruth(nil) != SQLUnresolved {
			t.Error("accepted an absent source")
		}
		changed := []byte(tc.input)
		changed[x.RawOperator[0]] = '?'
		if x.ConstantTruth(changed) != SQLUnresolved {
			t.Error("accepted a different operator")
		}
	}
}
