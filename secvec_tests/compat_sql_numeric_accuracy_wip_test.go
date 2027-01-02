//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"net/url"
	"strings"
	"testing"
)

func TestNumericSQLSource(t *testing.T) {
	const text = "23 AND 65=65"
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			value, role string
			decoded     bool
		}{
			{text, "numeric_predicate", false},
			{"23 OR 65= 12", "numeric_predicate", false},
			{"23\u00a0AND\u00a065=65", "numeric_predicate", true},
			{"23\xa0AND\xa065=65", "numeric_predicate", true},
			{"２３　ＡＮＤ　６５＝６５", "numeric_predicate", true},
			{"23 ORDER BY 4", "numeric_ordinals", false},
			{"２３ ＡＮＤ ６５＝６５", "numeric_predicate", true},
			{"４２ ＡＮＤ ７＝７", "numeric_predicate", true},
			{strings.ReplaceAll(url.QueryEscape(text), "+", "%20"), "numeric_predicate", true},
		} {
			input := []byte(tc.value)
			a, err := m.DetectPayload(input)
			ev := a.Evidence
			if err != nil || !a.Alert || a.Review || a.Incomplete || a.Family != secvec.ClassSQLi ||
				!ev.Localized || ev.DominantChain != tc.role || ev.Decoded != tc.decoded ||
				ev.ByteStart != 0 || ev.ByteEnd != len(input) {
				t.Errorf("%q: alert=%v family=%s evidence=%+v err=%v", input, a.Alert, a.Family, ev, err)
			}
			v := secvec.EmbedPayload2x(input)
			if max(v[secvec.DimPrimTautology], v[secvec.DimPrimSQLDML]) < .8 || secvec.EmbedPayload(input) != v.ToPVec() {
				t.Errorf("%q: scalar gate or prefix mismatch", input)
			}
		}
	}
}

func TestNumericComparisonProjection(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"5 AND 1=1", "5 AND 73=73", "5 AND 100 =100", "5 AND 40= 2"} {
		var pairs uint16
		result, err := m.DetectPayloadWithStructure([]byte(input), ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, func(p secvec.PayloadStructure) {
			pairs = p.Structure.Tracks[p.Structure.FieldView()].SQL.Pairs.LiteralPairs
		})
		if err != nil || pairs != 1 || !result.Alert || result.Family != secvec.ClassSQLi {
			t.Errorf("%q: %d literal pairs, alert %t, family %s, err %v", input, pairs, result.Alert, result.Family, err)
		}
	}
}
