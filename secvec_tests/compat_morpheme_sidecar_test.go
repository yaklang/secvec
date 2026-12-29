package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeSidecarPreservesLegacyVectorsBitIdentical(t *testing.T) {
	samples := []string{
		"SELECT * FROM users WHERE id = 1",
		"<script>alert(1)</script>",
		"normal business search for wireless keyboard 2026",
		"你好，请问订单 20261223 发货了吗？",
	}
	for _, s := range samples {
		raw := []byte(s)
		p1 := secvec.EmbedPayload(raw)
		p2 := secvec.EmbedPayload2x(raw)
		mv := secvec.EmbedMorphemeSidecar(raw, morpheme.ModePayload)
		fused := secvec.FusePVec2xAndMorpheme128(p2, mv)

		// Prefix [0..63] must match PVec bit-for-bit; [0..127] must match PVec2x bit-for-bit
		for i := 0; i < secvec.DimPVec; i++ {
			if math.Float32bits(fused[i]) != math.Float32bits(p1[i]) {
				t.Fatalf("PVec coordinate %d altered by sidecar fusion", i)
			}
		}
		for i := 0; i < secvec.DimPVec2x; i++ {
			if math.Float32bits(fused[i]) != math.Float32bits(p2[i]) {
				t.Fatalf("PVec2x coordinate %d altered by sidecar fusion", i)
			}
		}
		// Matryoshka prefixes Semantic32 and Semantic64 must match Semantic128 prefix bit-for-bit
		s32 := mv.To32()
		s64 := mv.To64()
		for i := 0; i < 32; i++ {
			if math.Float32bits(s32[i]) != math.Float32bits(mv[i]) {
				t.Fatalf("Semantic32[%d] mismatch", i)
			}
		}
		for i := 0; i < 64; i++ {
			if math.Float32bits(s64[i]) != math.Float32bits(mv[i]) {
				t.Fatalf("Semantic64[%d] mismatch", i)
			}
		}
	}
}

func TestCompositeReducerRoutesComparison(t *testing.T) {
	// Nested parenthesized arithmetic comparison: "(1 + 2) = (5 - 2)"
	// Route A (flat 8-token window) cannot fold across parentheses into ConstantTrue,
	// whereas Route B and Hybrid BC reduce both groups and prove ConstantTrue!
	nested := []byte("(1 + 2) = (5 - 2)")
	ws := morpheme.NewWorkspace()

	cfgA := morpheme.DefaultConfig()
	cfgA.Route = morpheme.RouteFixedWindowA
	ws.Scan(nested, cfgA)
	vA := ws.ProjectVector()

	cfgBC := morpheme.DefaultConfig()
	cfgBC.Route = morpheme.RouteHybridBC
	ws.Scan(nested, cfgBC)
	vBC := ws.ProjectVector()

	if vA[morpheme.DimTruthConstantTrue] != 0 {
		t.Fatalf("expected flat Route A not to prove nested parenthesized ConstantTrue, got %v", vA[morpheme.DimTruthConstantTrue])
	}
	if vBC[morpheme.DimTruthConstantTrue] == 0 {
		t.Fatalf("expected Hybrid BC to fold '(1 + 2) = (5 - 2)' -> TruthConstantTrue, got 0")
	}

	// Route B alone does not compute observer language affinities, whereas Hybrid BC does!
	sqlFrag := []byte("1' OR (1 + 2) = 3 --")
	cfgB := morpheme.DefaultConfig()
	cfgB.Route = morpheme.RouteShiftReduceB
	ws.Scan(sqlFrag, cfgB)
	vB := ws.ProjectVector()

	ws.Scan(sqlFrag, cfgBC)
	vBC2 := ws.ProjectVector()
	if vB[morpheme.DimTruthConstantTrue] == 0 || vBC2[morpheme.DimTruthConstantTrue] == 0 {
		t.Fatalf("expected both Route B and Hybrid BC to prove ConstantTrue on %q", sqlFrag)
	}
	if vBC2[morpheme.DimLangSQL] <= vB[morpheme.DimLangSQL] {
		t.Fatalf("expected Hybrid BC observer to populate SQL language affinity (%v > %v)",
			vBC2[morpheme.DimLangSQL], vB[morpheme.DimLangSQL])
	}
}

func TestAuthorizedSidecarLearnerZeroLeakageAndRepresentations(t *testing.T) {
	trainSet, holdoutSet := secvec.BuildAuthorizedMorphemeTrainingSamples()
	if len(trainSet) == 0 || len(holdoutSet) == 0 {
		t.Fatalf("expected non-empty authorized train and holdout splits")
	}

	// Verify strict template/group isolation between train and holdout!
	trainGroups := make(map[string]bool, len(trainSet))
	for _, s := range trainSet {
		if s.GroupKey != "" {
			trainGroups[s.GroupKey] = true
		}
	}
	for _, s := range holdoutSet {
		if s.GroupKey != "" && trainGroups[s.GroupKey] {
			t.Fatalf("data governance violation: GroupKey %q present in both train and holdout", s.GroupKey)
		}
	}

	// Train Semantic128 lightweight sidecar model strictly on authorized trainSet
	mdl, err := secvec.TrainMorphemeSidecarModel(trainSet, secvec.RepSemantic128, "BuildPayloadBenchmarkDataset.trainSet")
	if err != nil {
		t.Fatalf("TrainMorphemeSidecarModel failed: %v", err)
	}

	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()
	var tp, fp, atkN, benN int
	for _, s := range holdoutSet {
		ws.Scan(s.Payload, cfg)
		mv := ws.ProjectVector()
		pred := mdl.PredictVector(mv[:])
		if s.IsAttack {
			atkN++
			if pred.IsAttack {
				tp++
			}
		} else {
			benN++
			if pred.IsAttack {
				fp++
			}
		}
	}
	if atkN == 0 || benN == 0 {
		t.Fatalf("unexpected class counts on holdout: atk=%d ben=%d", atkN, benN)
	}
	recall := float64(tp) / float64(atkN)
	if recall < 0.70 {
		t.Fatalf("standalone Semantic128 sidecar model holdout recall unexpectedly low: %.3f (tp=%d/%d, fp=%d/%d)",
			recall, tp, atkN, fp, benN)
	}
}
