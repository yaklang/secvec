package secvec_tests

import (
	"fmt"
	"math"
	"testing"

	"github.com/yaklang/secvec"
)

// Generate distinct fine centers around groups of released centers. Keep the head,
// classes and inputs identical when comparing the cost of different capacities.
func capacityModel(t testing.TB, perClass int) *secvec.Model {
	t.Helper()
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	if perClass == 0 {
		return m
	}
	rng := fixtureSplitMix{state: 7732}
	for i := range m.Classes {
		orig := m.Classes[i].Prototypes
		fine := make([]secvec.Prototype, perClass)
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
	m = m.Clone()
	return m
}

func TestHighCapacityPrototypeRouting(t *testing.T) {
	cfg := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg.ServerHighCapacity = true
	for _, n := range []int{64, 96, 128} {
		if got := cfg.PrototypeBudget(n*256, 1000000); got != n {
			t.Fatalf("class cap %d, want %d", got, n)
		}
	}
	m := capacityModel(t, 145) // Exercises short tail groups and the 1024-dot tile boundary.
	if m.PrototypeLayout().Count <= 1024 || (*secvec.Model)(nil).InferenceKernels().Compiled && !m.InferenceKernels().Prepared {
		t.Fatal("large model unavailable")
	}
	rng := fixtureSplitMix{state: 916}
	for i := 0; i < 32; i++ {
		var v secvec.PVec2x
		for d := range v {
			if i%3 == 0 && d >= 64 || i%4 == 0 && d%7 != 0 {
				continue
			}
			v[d] = float32(2*rng.float64() - 1)
		}
		p := m.PredictFast2x(v)
		ref := m.PredictPortable(v[:], false)
		if p.Label != ref.Label || math.Abs(float64(p.Confidence-ref.Confidence)) >= 1e-4 || math.Abs(float64(p.ProtoSimilarity-ref.ProtoSimilarity)) >= 1e-4 {
			t.Fatalf("backend drift on query %d", i)
		}
		if !m.InferenceKernels().Prepared {
			continue
		}
		route, ok := m.NativePrototypes(v[:])
		if !ok || route.Classes != len(m.Classes) {
			t.Fatal("missing native prototype scores")
		}
		sims, winners, mask := route.Similarity, route.Winner, route.Mask
		var u secvec.PVec2x
		secvec.TierUnitInto(u[:], v[:])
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
				score := dot / math.Sqrt(qnorm) * inverseFactor(t, m, mask, c, j)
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
		v := [4]secvec.PVec2x{secvec.EmbedPayload2xString("blue"), secvec.EmbedPayload2xString("select city from directory"), secvec.EmbedPayload2xString("field=example"), secvec.EmbedPayload2xString("item/2024/05")}
		b.Run(fmt.Sprintf("%d", m.PrototypeLayout().Count), func(b *testing.B) {
			b.StopTimer()
			maxErr := float64(0)
			probes := append([]secvec.PVec2x(nil), v[:]...)
			rng := fixtureSplitMix{state: 47}
			for i := 0; i < 32; i++ {
				var x secvec.PVec2x
				for k := range x {
					if (i%2 == 0 && k >= 64) || (i%3 == 0 && k%5 != 0) {
						continue
					}
					x[k] = float32(2*rng.float64() - 1)
				}
				probes = append(probes, x)
			}
			for _, x := range probes {
				fast, ref := m.PredictFast2x(x), m.PredictPortable(x[:], false)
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
			if m.InferenceKernels().Prepared {
				b.ReportMetric(float64(m.PrototypeLayout().SlabBytes)/1048576, "MiB/c-slab")
			}

		})
	}
}

func TestOperatorEvidenceCoordinates(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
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
		report := secvec.ExplainPayloadEvidence2x(raw, m)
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
	if !(*secvec.Model)(nil).InferenceKernels().Compiled {
		t.Skip("requires C backend")
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	m, err = m.Upgrade(256)
	if err != nil {
		t.Fatal(err)
	}
	rng := fixtureSplitMix{state: 263}
	for d := range m.FeatureWeights {
		m.FeatureWeights[d] = float32(0.5 + rng.float64())
	}
	for c := range m.Classes {
		ps := make([]secvec.Prototype, 69)
		for i := range ps {
			u := make([]float32, 256)
			for d := range u {
				u[d] = float32(2*rng.float64() - 1)
			}
			ps[i] = secvec.Prototype{UnitCenter: u, RawMean: u}
		}
		// Every member of the first class ties, including across tile boundaries.
		if c == 0 {
			for i := 1; i < len(ps); i++ {
				ps[i] = ps[0]
			}
		}
		m.Classes[c].Prototypes = ps
	}
	m = m.Clone()
	for mask := 1; mask < 16; mask += 2 {
		var x, u secvec.PVec4x
		for k := range x {
			if mask&(1<<(k/64)) != 0 {
				x[k] = float32(2*rng.float64() - 1)
			}
		}
		secvec.TierUnitInto(u[:], x[:])
		var da float64
		for k, v := range u {
			da += float64(v*m.FeatureWeights[k]) * float64(v)
		}
		route, ok := m.NativePrototypes(x[:])
		if !ok || route.Classes != len(m.Classes) {
			t.Fatal("missing native prototype scores")
		}
		sim, win, gotMask := route.Similarity, route.Winner, route.Mask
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
				best = max(best, dot/math.Sqrt(da)*inverseFactor(t, m, mask, c, i))
			}
			if math.Abs(best-float64(sim[c])) >= 1e-5 {
				t.Fatalf("mask %d class %d mispruned", mask, c)
			}
		}
	}
}
