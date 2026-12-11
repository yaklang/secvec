package secvec

import (
	"fmt"
	"math"
	"testing"
)

// Generate distinct fine centers around groups of released centers. Keep the head,
// classes and inputs identical when comparing the cost of different capacities.
func capacityModel(t testing.TB, perClass int) *Model {
	t.Helper()
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	if perClass == 0 {
		return m
	}
	rng := splitMix64{state: 7732}
	for i := range m.Classes {
		orig := m.Classes[i].Prototypes
		fine := make([]Prototype, perClass)
		for j := range fine {
			p := orig[(j/16)%len(orig)]
			p.UnitCenter = append([]float32(nil), p.UnitCenter...)
			for d := range p.UnitCenter {
				p.UnitCenter[d] += float32((rng.float64() - 0.5) * 0.02)
			}
			fine[j] = p
		}
		m.Classes[i].Prototypes = fine
	}
	m.refreshProtoNormCache()
	return m
}

func TestHighCapacityPrototypeRouting(t *testing.T) {
	cfg := DefaultTrainConfig(SpacePayload)
	cfg.ServerHighCapacity = true
	for _, n := range []int{64, 96, 128} {
		if got := computeAdaptiveMaxPrototypes(n*256, 1000000, cfg); got != n {
			t.Fatalf("class cap %d, want %d", got, n)
		}
	}
	m := capacityModel(t, 145) // Exercises short tail groups and the 1024-dot tile boundary.
	if m.totalProtos <= 1024 || hasCFastNN && m.cFast == nil {
		t.Fatal("large model unavailable")
	}
	rng := splitMix64{state: 916}
	for i := 0; i < 32; i++ {
		var v PVec2x
		for d := range v {
			if i%3 == 0 && d >= 64 || i%4 == 0 && d%7 != 0 {
				continue
			}
			v[d] = float32(2*rng.float64() - 1)
		}
		p := m.PredictFast2x(v)
		ref := m.predictSliceCoreMode(v[:], false, false)
		if p.Label != ref.Label || math.Abs(float64(p.Confidence-ref.Confidence)) >= 1e-4 || math.Abs(float64(p.ProtoSimilarity-ref.ProtoSimilarity)) >= 1e-4 {
			t.Fatalf("backend drift on query %d", i)
		}
		if m.cFast == nil {
			continue
		}
		var sims, pp, mp [64]float32
		var winners [64]int32
		_, _, _, mask := m.cFast.runCFusedInfer(v[:], sims[:len(m.Classes)], winners[:len(m.Classes)], pp[:len(m.Classes)], mp[:len(m.Classes)])
		var u PVec2x
		TierUnitInto(u[:], v[:])
		var qnorm float64
		for d, x := range u {
			if mask&(1<<uint(d/64)) != 0 {
				qnorm += float64(x*m.FeatureWeights[d]) * float64(x)
			}
		}
		for c, ce := range m.Classes {
			best := -1.
			winnerScore := -1.
			for j, p := range ce.Prototypes {
				var dot float64
				for d, x := range u {
					if mask&(1<<uint(d/64)) != 0 {
						dot += float64(x*m.FeatureWeights[d]) * float64(p.UnitCenter[d])
					}
				}
				score := dot / math.Sqrt(qnorm) * float64(m.protoInvNorm[mask][m.classProtoOff[c]+j])
				best = math.Max(best, score)
				if j == int(winners[c]) {
					winnerScore = score
				}
			}
			if math.Abs(float64(sims[c])-best) >= 1e-5 || math.Abs(winnerScore-best) >= 1e-5 {
				t.Fatalf("query %d class %d differs from exhaustive search", i, c)
			}
		}
	}
}

func BenchmarkPrototypeCapacity(b *testing.B) {
	for _, n := range []int{0, 64, 128} {
		m := capacityModel(b, n)
		v := [4]PVec2x{EmbedPayload2xString("blue"), EmbedPayload2xString("select city from directory"), EmbedPayload2xString("field=example"), EmbedPayload2xString("item/2024/05")}
		b.Run(fmt.Sprintf("%d", m.totalProtos), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				m.PredictFast2x(v[i%len(v)])
			}
		})
	}
}

func TestOperatorEvidenceCoordinates(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text, track string
		end         int
	}{
		{"item UNION SELECT city FROM directory", "raw", 18},
		{"item %55%4e%49%4f%4e %53%45%4c%45%43%54 city FROM directory", "decoded", 40},
	} {
		raw := []byte(tc.text)
		report := ExplainPayloadEvidence2x(raw, m)
		found := false
		for _, e := range report.Evidence {
			if e.ByteStart < 0 || e.ByteEnd > len(raw) || e.ByteStart >= e.ByteEnd || e.Chain == "" {
				t.Fatalf("bad source range %+v", e)
			}
			if e.Chain == "sql_union_core" && e.Track == tc.track && e.ByteStart == 5 && e.ByteEnd == tc.end {
				found = true
			}
		}
		if !found {
			t.Errorf("%s span missing: %+v", tc.track, report.Evidence)
		}
	}
}
