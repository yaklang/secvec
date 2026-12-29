package secvec_tests

import (
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestDocumentSpellingSurvivesReduction(t *testing.T) {
	for _, s := range []string{
		strings.Repeat("r", 2049),
		strings.Repeat("u", 1536) + "茶" + strings.Repeat("w", 557),
		strings.Repeat("p", 170) + "ma" + strings.Repeat("w", 2224),
		strings.Repeat("z", 65536) + "🐢",
		strings.Repeat("a", 1024) + "\r\n" + strings.Repeat("b", 1025),
	} {
		h, n := nextDocumentMetrics(s)
		a := sv.AnalyzeDocument([]byte(s), sv.SensitivityBalanced)
		if a.ScannedBytes != len(s) {
			t.Errorf("width %d, last source boundary %d", len(s), a.ScannedBytes)
		}
		for _, v := range []sv.PVec2x{a.AggregatedVec, sv.EmbedPayload2xString(s), sv.EmbedPayloadWithProfile([]byte(s), sv.SensitivityStrict)} {
			if math.Abs(float64(v[sv.DimShannonEntropy])-h) > 1e-6 || math.Abs(float64(v[sv.DimPayloadLenLog])-n) > 1e-6 {
				t.Errorf("width %d got (%g,%g), want (%g,%g)", len(s), v[sv.DimShannonEntropy], v[sv.DimPayloadLenLog], h, n)
				break
			}
		}
	}
}

func nextDocumentMetrics(s string) (h, n float64) {
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	for _, f := range freq {
		if f > 0 {
			p := float64(f) / float64(len(s))
			h -= p * math.Log2(p) / 8
		}
	}
	return h, min(1, math.Log1p(float64(len(s)))/math.Log1p(4096))
}
