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
		var sims [64]float32
		var pp, mp [64]float64
		var winners [64]int32
		_, _, _, mask := m.cFast.runCFusedInfer(v[:], sims[:len(m.Classes)], winners[:len(m.Classes)], pp[:len(m.Classes)], mp[:len(m.Classes)], true, false)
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
	for _, n := range []int{0, 64, 128, 512, 1024} {
		m := capacityModel(b, n)
		v := [4]PVec2x{EmbedPayload2xString("blue"), EmbedPayload2xString("select city from directory"), EmbedPayload2xString("field=example"), EmbedPayload2xString("item/2024/05")}
		b.Run(fmt.Sprintf("%d", m.totalProtos), func(b *testing.B) {
			b.StopTimer()
			maxErr := float64(0)
			probes := append([]PVec2x(nil), v[:]...)
			rng := splitMix64{state: 47}
			for i := 0; i < 32; i++ {
				var x PVec2x
				for k := range x {
					if (i%2 == 0 && k >= 64) || (i%3 == 0 && k%5 != 0) {
						continue
					}
					x[k] = float32(2*rng.float64() - 1)
				}
				probes = append(probes, x)
			}
			for _, x := range probes {
				fast, ref := m.PredictFast2x(x), m.predictSliceCoreMode(x[:], false, false)
				maxErr = max(maxErr, math.Abs(float64(fast.Confidence-ref.Confidence)))
				if fast.Label != ref.Label || maxErr >= 1e-5 {
					b.Fatal("prediction differs from exhaustive reference")
				}
			}
			b.ResetTimer()
			b.StartTimer()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				m.PredictFast2x(v[i%len(v)])
			}
			b.StopTimer()
			b.ReportMetric(maxErr, "max-conf-delta")
			if m.cFast != nil {
				b.ReportMetric(float64(m.cFast.slabBytes)/1048576, "MiB/c-slab")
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

func TestSphereMaskRoutingAndTies(t *testing.T) {
	if !hasCFastNN {
		t.Skip("requires C backend")
	}
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	m, err = m.Upgrade(256)
	if err != nil {
		t.Fatal(err)
	}
	rng := splitMix64{state: 263}
	for d := range m.FeatureWeights {
		m.FeatureWeights[d] = float32(0.5 + rng.float64())
	}
	for c := range m.Classes {
		ps := make([]Prototype, 69)
		for i := range ps {
			u := make([]float32, 256)
			for d := range u {
				u[d] = float32(2*rng.float64() - 1)
			}
			ps[i] = Prototype{UnitCenter: u, RawMean: u}
		}
		// Every member of the first class ties, including across tile boundaries.
		if c == 0 {
			for i := 1; i < len(ps); i++ {
				ps[i] = ps[0]
			}
		}
		m.Classes[c].Prototypes = ps
	}
	m.refreshProtoNormCache()
	for mask := 1; mask < 16; mask += 2 {
		var x, u PVec4x
		for k := range x {
			if mask&(1<<(k/64)) != 0 {
				x[k] = float32(2*rng.float64() - 1)
			}
		}
		TierUnitInto(u[:], x[:])
		var da float64
		for k, v := range u {
			da += float64(v*m.FeatureWeights[k]) * float64(v)
		}
		n := len(m.Classes)
		sim := make([]float32, n)
		pp, mp := make([]float64, n), make([]float64, n)
		win := make([]int32, n)
		_, _, _, gotMask := m.cFast.runCFusedInfer(x[:], sim, win, pp, mp, true, false)
		if gotMask != mask || win[0] != 0 {
			t.Fatalf("mask %d got mask %d and tied winner %d", mask, gotMask, win[0])
		}
		for c, cl := range m.Classes {
			best := -1.
			for i, p := range cl.Prototypes {
				dot := 0.
				for k, v := range u {
					dot += float64(v*m.FeatureWeights[k]) * float64(p.UnitCenter[k])
				}
				best = max(best, dot/math.Sqrt(da)*float64(m.protoInvNorm[mask][m.classProtoOff[c]+i]))
			}
			if math.Abs(best-float64(sim[c])) >= 1e-5 {
				t.Fatalf("mask %d class %d mispruned", mask, c)
			}
		}
	}
}
