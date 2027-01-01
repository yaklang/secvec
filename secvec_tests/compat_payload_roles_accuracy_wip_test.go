//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/secvec"
	"reflect"
	"strings"
	"testing"
)

func TestPayloadRankRolesSinglePass(t *testing.T) {
	for _, get := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := get()
		if err != nil {
			t.Fatal(err)
		}
		for _, feature := range []byte{185, 216, 232, 247} {
			f := roleMember(feature, 248, .25)
			a, err := secvec.DecodePayloadRankModel(roleSet(f, f, f))
			if err != nil {
				t.Fatal(err)
			}
			var yes, no bool
			for _, text := range []string{"plain words", "<aside>text</aside>", "select a from table1 where a = 4", "<a>select %20 name</a>", strings.Repeat("外部内容\n\n", 1900) + "\n\nselect a from b"} {
				b := []byte(text)
				original := bytes.Clone(b)
				var seen []float32
				want, e := m.DetectPayloadWithStructure(b, a.SyntaxOptions(), func(s secvec.PayloadStructure) {
					var x [64]float32
					copy(x[:32], s.Structure.Markup[4:36])
					copy(x[32:], s.Structure.SQLRoles[:32])
					seen = append(seen, x[feature-184])
				})
				if e != nil || want.Segments != len(seen) {
					t.Fatalf("observation %v", e)
				}
				got, r, e := m.DetectPayloadWithRank(b, a)
				if e != nil || !reflect.DeepEqual(got, want) || !r.Available || r.Index != want.Evidence.Index || !bytes.Equal(b, original) {
					t.Fatalf("changed detection %v", e)
				}
				high := seen[r.Index] > .5
				yes, no = yes || high, no || !high
				if (r.Margin > 0) != high {
					t.Fatalf("coordinate %d disagrees", feature)
				}
				result, e := m.DetectPayloadResult(b, secvec.PayloadResultOptions{Ranker: a})
				if e != nil || result.RiskSource != secvec.PayloadRankingRisk || result.RiskScore != r.Score || result.AttackProbability != nil || result.Alert != got.Alert || result.Review != got.Review {
					t.Fatalf("result mismatch %+v %v", result, e)
				}
			}
			if !yes || !no {
				t.Fatalf("coordinate %d lacks contrast", feature)
			}
		}
	}
}
