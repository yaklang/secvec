// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/rand"
	"net/netip"
	"os"
	"testing"
	"time"
)

func stateModelTestForest(magic string, bias, weak, decision, high float64) []byte {
	var buf bytes.Buffer
	var hdr [44]byte
	copy(hdr[:8], magic)
	binary.LittleEndian.PutUint16(hdr[8:], DimStateModelVec)
	binary.LittleEndian.PutUint16(hdr[10:], 8)
	binary.LittleEndian.PutUint64(hdr[12:], math.Float64bits(bias))
	binary.LittleEndian.PutUint64(hdr[20:], math.Float64bits(weak))
	binary.LittleEndian.PutUint64(hdr[28:], math.Float64bits(decision))
	binary.LittleEndian.PutUint64(hdr[36:], math.Float64bits(high))
	buf.Write(hdr[:])
	// Eight 13-node trees satisfy compileRankForest's interleave threshold
	// while every leaf has value 0 so the forest score equals bias.
	for ti := 0; ti < 8; ti++ {
		buf.WriteByte(13)
		for j := 0; j < 13; j++ {
			var node [11]byte
			if j < 6 {
				node[0] = byte(DimStateModelViewActor)
				node[1] = byte(2*j + 1)
				node[2] = byte(2*j + 2)
			} else {
				node[0] = 255
			}
			binary.LittleEndian.PutUint64(node[3:], math.Float64bits(0))
			buf.Write(node[:])
		}
	}
	sum := sha256.Sum256(buf.Bytes())
	return append(buf.Bytes(), sum[:]...)
}

func stateModelTestBundle(outerMagic string, replicas uint32, forests [][]byte, trailing []byte) []byte {
	var payload bytes.Buffer
	var head [12]byte
	copy(head[:8], outerMagic)
	binary.LittleEndian.PutUint32(head[8:], replicas)
	payload.Write(head[:])
	for _, f := range forests {
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(f)))
		payload.Write(n[:])
		payload.Write(f)
	}
	payload.Write(trailing)
	sum := sha256.Sum256(payload.Bytes())
	return append(payload.Bytes(), sum[:]...)
}

func stateModelTestBlob(mainBias, cutBenign, cutReview, cutBlock float64, headMargins, headDecisions [NumStateThreatFamilies]float64) []byte {
	forests := make([][]byte, 0, 1+NumStateThreatFamilies)
	forests = append(forests, stateModelTestForest("SVHCLM01", mainBias, cutBenign, cutReview, cutBlock))
	for i := 0; i < NumStateThreatFamilies; i++ {
		d := headDecisions[i]
		forests = append(forests, stateModelTestForest("SVHCLF01", headMargins[i], d-1, d, d+1))
	}
	return stateModelTestBundle("SVHCLU01", 1, forests, nil)
}

func TestStateModelDimSpecs(t *testing.T) {
	specs := AllStateModelDimSpecs()
	if len(specs) != DimStateModelVec || len(specs) != 104 {
		t.Fatalf("AllStateModelDimSpecs len=%d want 104", len(specs))
	}
	if DimStateModelActive != 99 || DimStateModelViewActor != 96 ||
		DimStateModelViewRouteShape != 97 || DimStateModelViewCampaign != 98 ||
		DimStateModelVec != 104 {
		t.Fatalf("state model dimension constants drifted: active=%d views=%d/%d/%d vec=%d",
			DimStateModelActive, DimStateModelViewActor, DimStateModelViewRouteShape,
			DimStateModelViewCampaign, DimStateModelVec)
	}
	base := AllClusterDimSpecs()
	for i := 0; i < DimClusterVec; i++ {
		if specs[i] != base[i] {
			t.Fatalf("spec[%d] does not preserve AllClusterDimSpecs: got=%+v want=%+v", i, specs[i], base[i])
		}
	}
	for i := DimStateModelViewActor; i < DimStateModelVec; i++ {
		if specs[i].Index != i {
			t.Fatalf("spec[%d].Index=%d", i, specs[i].Index)
		}
		if specs[i].Monotonic != 0 {
			t.Fatalf("spec[%d] monotonic=%d want 0", i, specs[i].Monotonic)
		}
		if specs[i].Name == "" || specs[i].Description == "" {
			t.Fatalf("spec[%d] missing metadata: %+v", i, specs[i])
		}
	}
	wantNames := []string{
		"state_view_actor", "state_view_route_shape", "state_view_campaign",
		"state_reserved_pad_0", "state_reserved_pad_1", "state_reserved_pad_2",
		"state_reserved_pad_3", "state_reserved_pad_4",
	}
	for i, want := range wantNames {
		if got := specs[DimStateModelViewActor+i].Name; got != want {
			t.Fatalf("spec[%d].Name=%q want %q", DimStateModelViewActor+i, got, want)
		}
	}
}

func TestBuildStateModelVector(t *testing.T) {
	var features ClusterVec
	for i := range features {
		features[i] = float32(i+1) / 100
	}
	for _, tc := range []struct {
		view ClusterViewKind
		idx  int
	}{
		{ClusterViewActor, DimStateModelViewActor},
		{ClusterViewRouteShape, DimStateModelViewRouteShape},
		{ClusterViewCampaign, DimStateModelViewCampaign},
	} {
		vec := BuildStateModelVector(&features, tc.view)
		for i := 0; i < DimClusterVec; i++ {
			if vec[i] != features[i] {
				t.Fatalf("view=%d feature[%d]=%g want %g", tc.view, i, vec[i], features[i])
			}
		}
		for i := DimStateModelViewActor; i <= DimStateModelViewCampaign; i++ {
			want := float32(0)
			if i == tc.idx {
				want = 1
			}
			if vec[i] != want {
				t.Fatalf("view=%d onehot[%d]=%g want %g", tc.view, i, vec[i], want)
			}
		}
		for i := DimStateModelActive; i < DimStateModelVec; i++ {
			if vec[i] != 0 {
				t.Fatalf("view=%d padding[%d]=%g want 0", tc.view, i, vec[i])
			}
		}
	}
	var nilVec StateModelVector
	got := BuildStateModelVector(nil, ClusterViewRouteShape)
	if got[DimStateModelViewRouteShape] != 1 {
		t.Fatal("nil feature vector lost view one-hot")
	}
	for i := 0; i < DimStateModelViewRouteShape; i++ {
		if got[i] != nilVec[i] {
			t.Fatalf("nil feature vector set feature[%d]=%g", i, got[i])
		}
	}
}

func TestDecodeStateClusterModelValidation(t *testing.T) {
	var heads, decs [NumStateThreatFamilies]float64
	for i := range decs {
		decs[i] = 0.5
	}
	valid := stateModelTestBlob(0.1, -2, 0, 1, heads, decs)
	model, err := DecodeStateClusterModel(valid)
	if err != nil {
		t.Fatalf("valid model rejected: %v", err)
	}
	cb, cr, ck := model.Cuts()
	if cb != -2 || cr != 0 || ck != 1 {
		t.Fatalf("cuts=(%g,%g,%g) want (-2,0,1)", cb, cr, ck)
	}
	if model.main.fallback != nil || len(model.main.blocks) == 0 {
		t.Fatalf("expected compiled branchless main forest: fallback=%v blocks=%d", model.main.fallback != nil, len(model.main.blocks))
	}
	// Rebuild the reference forests to test mutations.
	forests := make([][]byte, 0, 8)
	forests = append(forests, stateModelTestForest("SVHCLM01", 0.1, -2, 0, 1))
	for i := 0; i < NumStateThreatFamilies; i++ {
		forests = append(forests, stateModelTestForest("SVHCLF01", 0, 0.0, 0.5, 1.5))
	}
	cloneForests := func() [][]byte {
		out := make([][]byte, len(forests))
		for i := range forests {
			out[i] = append([]byte(nil), forests[i]...)
		}
		return out
	}

	rejects := []struct {
		name string
		data []byte
	}{
		{"truncated", valid[:20]},
		{"bad outer sha", func() []byte {
			b := append([]byte(nil), valid...)
			b[len(b)-1] ^= 1
			return b
		}()},
		{"bad inner sha", func() []byte {
			fs := cloneForests()
			fs[0][len(fs[0])-1] ^= 1
			return stateModelTestBundle("SVHCLU01", 1, fs, nil)
		}()},
		{"wrong outer magic", stateModelTestBundle("SVHCLU02", 1, cloneForests(), nil)},
		{"wrong inner magic", func() []byte {
			fs := cloneForests()
			fs[0] = stateModelTestForest("SVHCLM02", 0.1, -2, 0, 1)
			return stateModelTestBundle("SVHCLU01", 1, fs, nil)
		}()},
		{"wrong head magic", func() []byte {
			fs := cloneForests()
			fs[3] = stateModelTestForest("SVHCLM01", 0, 0, 0.5, 1.5)
			return stateModelTestBundle("SVHCLU01", 1, fs, nil)
		}()},
		{"zero replicas", stateModelTestBundle("SVHCLU01", 0, cloneForests(), nil)},
		{"even replicas", stateModelTestBundle("SVHCLU01", 2, cloneForests(), nil)},
		{"too many replicas", stateModelTestBundle("SVHCLU01", 7, cloneForests(), nil)},
		{"trailing garbage", stateModelTestBundle("SVHCLU01", 1, cloneForests(), []byte{1, 2, 3, 4})},
		{"missing head", stateModelTestBundle("SVHCLU01", 1, cloneForests()[:7], nil)},
	}
	for _, tc := range rejects {
		if _, err := DecodeStateClusterModel(tc.data); err == nil {
			t.Fatalf("Decode accepted %s", tc.name)
		}
	}
}

func TestStateClusterModelPredictLayerZeroAndAttribution(t *testing.T) {
	var features ClusterVec
	for i := range features {
		features[i] = float32(i%17) / 20
	}
	var headMargins = [NumStateThreatFamilies]float64{0.5, 0.2, 0.1, 0.4, 0.3, 0.0, 0.6}
	var headDecisions = [NumStateThreatFamilies]float64{0.25, 0.25, 0.25, 0.25, 0.25, 0.25, 0.25}

	low, err := DecodeStateClusterModel(stateModelTestBlob(-3, -2, 0, 1, headMargins, headDecisions))
	if err != nil {
		t.Fatal(err)
	}
	// Layer-0 monotonic safety: margin <= cutBenign may only auto-resolve
	// when mayResolveBenign is true AND the view is RouteShape.
	if got := low.Predict(&features, ClusterViewRouteShape, true); got.Action != StateActionAutoResolveBenign || got.Margin != -3 {
		t.Fatalf("eligible RouteShape benign prediction=%+v", got)
	}
	for _, tc := range []struct {
		view      ClusterViewKind
		mayBenign bool
	}{
		{ClusterViewRouteShape, false},
		{ClusterViewActor, true},
		{ClusterViewActor, false},
		{ClusterViewCampaign, true},
		{ClusterViewCampaign, false},
	} {
		if got := low.Predict(&features, tc.view, tc.mayBenign); got.Action == StateActionAutoResolveBenign || got.Action != StateActionNone {
			t.Fatalf("unsafe AutoResolveBenign view=%d may=%v: %+v", tc.view, tc.mayBenign, got)
		}
	}
	if got := low.Predict(&features, ClusterViewRouteShape, true); got.TopFamily != StateThreatNone || got.Signals != 0 {
		t.Fatalf("below-review prediction unexpectedly attributed: %+v", got)
	}

	mid, err := DecodeStateClusterModel(stateModelTestBlob(-1, -2, 0, 1, headMargins, headDecisions))
	if err != nil {
		t.Fatal(err)
	}
	if got := mid.Predict(&features, ClusterViewRouteShape, true); got.Action != StateActionNone {
		t.Fatalf("between cutBenign and cutReview action=%d want none", got.Action)
	}
	if got := mid.Predict(&features, ClusterViewRouteShape, false); got.Action != StateActionNone {
		t.Fatalf("mid non-benign action=%d want none", got.Action)
	}

	review, err := DecodeStateClusterModel(stateModelTestBlob(0.5, -2, 0, 1, headMargins, headDecisions))
	if err != nil {
		t.Fatal(err)
	}
	got := review.Predict(&features, ClusterViewRouteShape, true)
	if got.Action != StateActionEscalateReview {
		t.Fatalf("review action=%d want escalate review", got.Action)
	}
	if got.TopFamily != StateThreatRareOutlierDiluted || got.FamilyMargin != 0.6 {
		t.Fatalf("top family=%v margin=%g want family7/0.6", got.TopFamily, got.FamilyMargin)
	}
	wantSignals := StateSignalBlindProbe | StateSignalReconScan | StateSignalDistributedCampaign | StateSignalRareRouteOutlier
	if got.Signals != wantSignals {
		t.Fatalf("signals=%#x want %#x", got.Signals, wantSignals)
	}
	for _, fam := range []StateThreatFamily{
		StateThreatBlindProbe, StateThreatSequentialIDOR, StateThreatCredentialStuffing,
		StateThreatReconScan, StateThreatDistributedCampaign, StateThreatAutomatedCadence,
		StateThreatRareOutlierDiluted,
	} {
		if fam.String() == "" || fam.SignalFlag() == 0 {
			t.Fatalf("family %d missing string/flag", fam)
		}
	}

	block, err := DecodeStateClusterModel(stateModelTestBlob(2, -2, 0, 1, headMargins, headDecisions))
	if err != nil {
		t.Fatal(err)
	}
	if got := block.Predict(&features, ClusterViewRouteShape, true); got.Action != StateActionEscalateBlock || got.TopFamily != StateThreatRareOutlierDiluted {
		t.Fatalf("block prediction=%+v", got)
	}
}

func TestStateClusterModelPredictZeroAlloc(t *testing.T) {
	var headMargins, headDecisions [NumStateThreatFamilies]float64
	for i := range headDecisions {
		headDecisions[i] = 0.25
		headMargins[i] = float64(i) * 0.1
	}
	review, err := DecodeStateClusterModel(stateModelTestBlob(0.5, -2, 0, 1, headMargins, headDecisions))
	if err != nil {
		t.Fatal(err)
	}
	var features ClusterVec
	for i := range features {
		features[i] = float32(i%11) / 16
	}
	if allocs := testing.AllocsPerRun(1000, func() {
		_ = review.Predict(&features, ClusterViewRouteShape, true)
	}); allocs != 0 {
		t.Fatalf("Predict allocs/run=%g want 0", allocs)
	}
	vec := BuildStateModelVector(&features, ClusterViewRouteShape)
	if allocs := testing.AllocsPerRun(1000, func() {
		_ = review.PredictVector(&vec, ClusterViewRouteShape, true)
	}); allocs != 0 {
		t.Fatalf("PredictVector allocs/run=%g want 0", allocs)
	}

	if data, err := os.ReadFile("assets/state_cluster.svhf"); err == nil {
		loaded, err := DecodeStateClusterModel(data)
		if err != nil {
			t.Fatalf("load assets/state_cluster.svhf: %v", err)
		}
		if allocs := testing.AllocsPerRun(100, func() {
			_ = loaded.Predict(&features, ClusterViewRouteShape, true)
		}); allocs != 0 {
			t.Fatalf("loaded model Predict allocs/run=%g want 0", allocs)
		}
	}
}

func TestDefaultStateClusterModelLoad(t *testing.T) {
	model, err := DefaultStateClusterModel()
	if err != nil {
		t.Fatalf("DefaultStateClusterModel: %v", err)
	}
	if model == nil || model.main == nil {
		t.Fatal("default state cluster model missing main forest")
	}
	cutBenign, cutReview, cutBlock := model.Cuts()
	if !(cutBenign < cutReview && cutReview < cutBlock) {
		t.Fatalf("default cuts not strictly ordered: %g < %g < %g", cutBenign, cutReview, cutBlock)
	}
	if cutReview < 0 {
		t.Fatalf("default cutReview=%g want >= 0", cutReview)
	}
	if len(model.main.blocks) != 11 || model.main.fallback != nil {
		t.Fatalf("stage-1 main compiled blocks=%d fallback=%v, want 11 branchless blocks/nil fallback",
			len(model.main.blocks), model.main.fallback != nil)
	}
	for i, head := range model.heads {
		if head == nil {
			t.Fatalf("stage-2 head %d missing", i+1)
		}
		if head.fallback != nil || len(head.blocks) != 3 {
			t.Fatalf("stage-2 head %d compiled blocks=%d fallback=%v, want 3 branchless blocks/nil fallback",
				i+1, len(head.blocks), head.fallback != nil)
		}
	}
}

func stateModelMilestoneObs(i int, v SVec, session uint64) StateObservation {
	env := StateEnvelope{
		RecordID:      uint64(i),
		TimestampNs:   int64(1_700_000_000_000_000_000) + int64(i)*int64(time.Second),
		SessionHash:   session,
		ExactRouteKey: 0x5151515151515151,
		FieldAndValID: uint64(1000 + i),
		FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
	}
	return stateTestObs(v, env)
}

func TestObserveLiveMilestoneCacheAndBreakGlass(t *testing.T) {
	var v SVec
	v[DimSVecAuthPresence] = .7
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .9
	v[DimSVecCueSQLi] = .10

	// Regular sequence: evaluate only at dyadic/half-dyadic milestones
	// 2,3,4,6,8 and serve cached verdicts at 1,5,7.
	sc := NewStateClusterer(DefaultStateClusterConfig())
	for i := 1; i <= 8; i++ {
		a := sc.ObserveLive(stateModelMilestoneObs(i, v, 0x1111222233334444))
		if a.Refs.ActorCount != uint32(i) {
			t.Fatalf("packet %d ActorCount=%d want %d", i, a.Refs.ActorCount, i)
		}
		wantEval := false
		switch i {
		case 2, 3, 4, 6, 8:
			wantEval = true
		}
		if a.ModelEvaluated != wantEval {
			t.Fatalf("packet count=%d ModelEvaluated=%v want %v", i, a.ModelEvaluated, wantEval)
		}
	}

	// Break-glass peak flame jump at non-milestone count==7 must wake model.
	scJump := NewStateClusterer(DefaultStateClusterConfig())
	for i := 1; i <= 6; i++ {
		a := scJump.ObserveLive(stateModelMilestoneObs(i, v, 0x5555666677778888))
		wantEval := i == 2 || i == 3 || i == 4 || i == 6
		if a.ModelEvaluated != wantEval {
			t.Fatalf("jump prefeed count=%d ModelEvaluated=%v want %v", i, a.ModelEvaluated, wantEval)
		}
	}
	vJump := v
	vJump[DimSVecCueSQLi] = .45
	a7 := scJump.ObserveLive(stateModelMilestoneObs(7, vJump, 0x5555666677778888))
	if a7.Refs.ActorCount != 7 {
		t.Fatalf("jump packet ActorCount=%d want 7", a7.Refs.ActorCount)
	}
	if !a7.ModelEvaluated {
		t.Fatal("break-glass peak flame jump at count=7 did not wake model evaluation")
	}
}

func TestObserveLivePeriodic64Wakeup(t *testing.T) {
	var v SVec
	v[DimSVecAuthPresence] = .7
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .9
	v[DimSVecCueSQLi] = .10

	sc := NewStateClusterer(DefaultStateClusterConfig())
	evals := make(map[int]bool)
	for i := 1; i <= 321; i++ {
		a := sc.ObserveLive(stateModelMilestoneObs(i, v, 0x777788889999aaaa))
		if a.Refs.ActorCount != uint32(i) {
			t.Fatalf("packet %d ActorCount=%d want %d", i, a.Refs.ActorCount, i)
		}
		evals[i] = a.ModelEvaluated
	}
	if !evals[320] {
		t.Fatal("count=320 (periodic multiple of 64) did not wake model evaluation")
	}
	if evals[319] {
		t.Fatal("count=319 unexpectedly woke model evaluation")
	}
	if evals[321] {
		t.Fatal("count=321 unexpectedly woke model evaluation")
	}
}

func TestObserveLiveRawResolverLockSafety(t *testing.T) {
	var headMargins, headDecisions [NumStateThreatFamilies]float64
	for i := range headDecisions {
		headDecisions[i] = .25
	}
	reviewModel, err := DecodeStateClusterModel(stateModelTestBlob(0.5, -2, 0, 1, headMargins, headDecisions))
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultStateClusterConfig()
	cfg.Model = reviewModel
	var sc *StateClusterer
	var callbacks int
	allInspected := true
	cfg.RawResolver = func(view ClusterViewKind, summary StateClusterSummary) StateLiveAction {
		callbacks++
		if summary.MedoidRecordIDs[0] == 0 {
			allInspected = false
		}
		if _, ok := sc.InspectCluster(view, summary.Key); !ok {
			allInspected = false
		}
		return StateActionEscalateBlock
	}
	sc = NewStateClusterer(cfg)

	var v SVec
	v[DimSVecAuthPresence] = .7
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .9
	for i := 1; i <= 2; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i),
			TimestampNs:   int64(1_700_000_000_000_000_000) + int64(i)*int64(time.Second),
			SessionHash:   0x9999aaaabbbbcccc,
			ExactRouteKey: 0x777788889999aaaa,
			FieldAndValID: uint64(100 + i),
			FlagsMeta:     svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 12),
		}
		a := sc.ObserveLive(stateTestObs(v, env))
		if i == 2 {
			if callbacks == 0 {
				t.Fatal("RawResolver never invoked for gray-zone EscalateReview")
			}
			if !allInspected {
				t.Fatal("RawResolver could not inspect cluster or missing medoid record id")
			}
			if a.Action != StateActionEscalateBlock {
				t.Fatalf("RawResolver block action=%d want EscalateBlock", a.Action)
			}
			if a.ThreatFamily != StateThreatBlindProbe {
				t.Fatalf("ThreatFamily=%v want blind_probe", a.ThreatFamily)
			}
		}
	}
}

func TestObserveLiveModelZeroAlloc(t *testing.T) {
	model, err := DefaultStateClusterModel()
	if err != nil {
		t.Fatal(err)
	}
	sc := NewStateClusterer(DefaultStateClusterConfig())
	if sc.model != model {
		t.Fatal("default model not bound into StateClusterer")
	}
	var v SVec
	v[DimSVecAuthPresence] = .7
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .9
	obs := stateModelMilestoneObs(1, v, 0xabcdef1234567890)
	obs.Envelope.SourceNetKey = svecSourceNetKey(stateTestSalt(), netip.MustParseAddr("203.0.113.9"))
	for i := 0; i < 4; i++ {
		sc.ObserveLive(obs)
		obs.Envelope.TimestampNs += int64(time.Millisecond)
	}
	if allocs := testing.AllocsPerRun(500, func() {
		obs.Envelope.TimestampNs += int64(time.Millisecond)
		_ = sc.ObserveLive(obs)
	}); allocs != 0 {
		t.Fatalf("ObserveLive with model allocs/run=%v want 0", allocs)
	}
}

func TestStateClusterModelMonotonicPerturbation10k(t *testing.T) {
	model, err := DefaultStateClusterModel()
	if err != nil {
		t.Fatalf("DefaultStateClusterModel: %v", err)
	}
	specs := AllStateModelDimSpecs()
	posDims := make([]int, 0, DimClusterVec)
	negDims := make([]int, 0, DimClusterVec)
	for i := 0; i < DimStateModelActive; i++ {
		switch specs[i].Monotonic {
		case 1:
			posDims = append(posDims, i)
		case -1:
			negDims = append(negDims, i)
		}
	}
	if len(posDims) == 0 || len(negDims) == 0 {
		t.Fatalf("expected both +1 and -1 monotonic dimensions: +%d -%d", len(posDims), len(negDims))
	}
	rng := rand.New(rand.NewSource(0x5ec7ec))
	views := []ClusterViewKind{ClusterViewActor, ClusterViewRouteShape, ClusterViewCampaign}
	type outcome struct {
		baseMargin float64
		newMargin  float64
	}
	for trial := 0; trial < 10000; trial++ {
		view := views[trial%len(views)]
		mayResolve := trial%3 == 0
		var base StateModelVector
		for i := 0; i < DimStateModelActive; i++ {
			if i >= DimStateModelViewActor {
				continue
			}
			v := float32(rng.Float64())
			if specs[i].Monotonic > 0 {
				v *= 0.75 // room to perturb upward
			} else if specs[i].Monotonic < 0 {
				v = 0.25 + 0.75*v // room to perturb downward
			}
			base[i] = v
		}
		switch view {
		case ClusterViewActor:
			base[DimStateModelViewActor] = 1
		case ClusterViewRouteShape:
			base[DimStateModelViewRouteShape] = 1
		case ClusterViewCampaign:
			base[DimStateModelViewCampaign] = 1
		}
		basePred := model.PredictVector(&base, view, mayResolve)

		next := base
		steps := 1 + rng.Intn(16)
		for s := 0; s < steps; s++ {
			if rng.Intn(2) == 0 {
				idx := posDims[rng.Intn(len(posDims))]
				delta := float32(0.001 + rng.Float64()*0.20)
				next[idx] = min(float32(1.0), next[idx]+delta)
			} else {
				idx := negDims[rng.Intn(len(negDims))]
				delta := float32(0.001 + rng.Float64()*0.20)
				next[idx] = max(float32(0.0), next[idx]-delta)
			}
		}
		nextPred := model.PredictVector(&next, view, mayResolve)
		if nextPred.Margin+1e-12 < basePred.Margin {
			t.Fatalf("trial %d view=%d monotonic perturbation decreased margin: base=%g new=%g",
				trial, view, basePred.Margin, nextPred.Margin)
		}
	}
	_ = outcome{}
}

func TestStateClusterModelPythonFloat64Parity(t *testing.T) {
	goldenPath := "/tmp/secvec-cluster-data/golden_val.bin"
	if env := os.Getenv("SECVEC_STATE_GOLDEN"); env != "" {
		goldenPath = env
	}
	const rowBytes = 440
	if _, err := os.Stat(goldenPath); err != nil {
		if os.IsNotExist(err) {
			t.Skip("golden parity fixture not present")
		}
		t.Fatalf("stat %s: %v", goldenPath, err)
	}
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read %s: %v", goldenPath, err)
	}
	if len(data) == 0 || len(data)%rowBytes != 0 {
		t.Fatalf("golden file length %d not a non-zero multiple of %d", len(data), rowBytes)
	}
	var model *StateClusterModel
	if modelPath := os.Getenv("SECVEC_STATE_MODEL"); modelPath != "" {
		raw, err := os.ReadFile(modelPath)
		if err != nil {
			t.Fatalf("read model %s: %v", modelPath, err)
		}
		model, err = DecodeStateClusterModel(raw)
		if err != nil {
			t.Fatalf("decode model %s: %v", modelPath, err)
		}
	} else {
		model, err = DefaultStateClusterModel()
		if err != nil {
			t.Fatalf("DefaultStateClusterModel: %v", err)
		}
	}
	for row := 0; row*rowBytes < len(data); row++ {
		rec := data[row*rowBytes : (row+1)*rowBytes]
		var vec StateModelVector
		for i := 0; i < DimStateModelVec; i++ {
			vec[i] = math.Float32frombits(binary.LittleEndian.Uint32(rec[4*i:]))
		}
		view := ClusterViewKind(rec[416])
		mayResolve := rec[417] != 0
		wantAction := StateLiveAction(rec[418])
		wantFamily := StateThreatFamily(rec[419])
		wantMargin := math.Float64frombits(binary.LittleEndian.Uint64(rec[424:432]))
		wantFamilyMargin := math.Float64frombits(binary.LittleEndian.Uint64(rec[432:440]))
		pred := model.PredictVector(&vec, view, mayResolve)
		if math.Abs(pred.Margin-wantMargin) >= 1e-9 {
			t.Fatalf("golden row %d view=%d margin=%0.12f want %0.12f", row, view, pred.Margin, wantMargin)
		}
		if pred.Action != wantAction {
			t.Fatalf("golden row %d action=%d want %d (margin=%g)", row, pred.Action, wantAction, pred.Margin)
		}
		if pred.Action >= StateActionEscalateReview {
			if pred.TopFamily != wantFamily {
				t.Fatalf("golden row %d top_family=%d want %d", row, pred.TopFamily, wantFamily)
			}
			if math.Abs(pred.FamilyMargin-wantFamilyMargin) >= 1e-9 {
				t.Fatalf("golden row %d family_margin=%0.12f want %0.12f", row, pred.FamilyMargin, wantFamilyMargin)
			}
		}
	}
}

func TestStateModelSHA256Pinning(t *testing.T) {
	embedded := EmbeddedStateClusterModelHash()
	if embedded == ([32]byte{}) {
		t.Fatal("EmbeddedStateClusterModelHash returned zero digest")
	}
	if got, want := embedded, sha256.Sum256(embeddedStateClusterModel); got != want {
		t.Fatalf("EmbeddedStateClusterModelHash=%x want %x", got, want)
	}
	if got := EmbeddedStateClusterModelSize(); got != len(embeddedStateClusterModel) {
		t.Fatalf("EmbeddedStateClusterModelSize=%d want %d", got, len(embeddedStateClusterModel))
	}
	model, err := DefaultStateClusterModel()
	if err != nil {
		t.Fatalf("DefaultStateClusterModel: %v", err)
	}
	if got := model.SHA256(); got != embedded {
		t.Fatalf("DefaultStateClusterModel().SHA256()=%x want %x", got, embedded)
	}
	var nilModel *StateClusterModel
	if got := nilModel.SHA256(); got != ([32]byte{}) {
		t.Fatalf("nil model SHA256=%x want zero", got)
	}
}
