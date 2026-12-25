// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

func stateTestObs(v SVec, env StateEnvelope) StateObservation {
	NormalizeSVecInto(&v, &v)
	return StateObservation{Vec: v.QuantizeSQ8(), Envelope: env}
}

func stateTestSalt() [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = byte(i*11 + 5)
	}
	return s
}

func TestStateClusterBlindInjectionQuoteOscillation(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	values := []string{"id", "id'", "id''", "id' AND 1=1", "id' AND 1=2", "id'"}
	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	for i, raw := range values {
		meta := ObserveMeta{RecordID: uint64(i + 1), TimestampNs: int64(i+1) * int64(1e9), TenantSalt: salt}
		_, obs := EmbedPayloadSVec([]byte(raw), meta)
		obs.Envelope.SessionHash = 0x1234567890abcdef
		obs.Envelope.FlagsMeta = svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10)
		sc.Observe(obs)
	}
	var found bool
	for _, s := range sc.Snapshot(1) {
		if s.View != ClusterViewActor || s.Count != 6 {
			continue
		}
		found = true
		if s.Std[DimSVecFocusQuoteImbalance] <= 0.20 {
			t.Fatalf("quote imbalance std = %g, want > 0.20", s.Std[DimSVecFocusQuoteImbalance])
		}
		if s.UniqueFocusVals < 4 {
			t.Fatalf("unique focus values = %d, want >= 4", s.UniqueFocusVals)
		}
		if s.Peak[DimSVecCueSQLi] <= 0.20 {
			t.Fatalf("peak SQLi cue = %g, want > 0.20", s.Peak[DimSVecCueSQLi])
		}
	}
	if !found {
		t.Fatal("blind-injection actor cluster not found")
	}
}

func TestStateClusterIDORSequentialEnumeration(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	var base SVec
	base[DimSVecActionMutability] = .15
	base[DimSVecResourceGranularity] = .85
	base[DimSVecDynSlotNumeric] = 1
	base[DimSVecContainerComplexity] = .25
	base[DimSVecParamCountLog] = .10
	session := uint64(0xabcdef0123456789)
	route := uint64(0x1111222233334444)
	for i := 0; i < 64; i++ {
		v := base
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   int64(i+1) * int64(500e6),
			SessionHash:   session,
			ExactRouteKey: route,
			FieldAndValID: uint64(0x10)<<32 | uint64(i+1),
			PrimaryIntID:  int64(10001 + i),
		}
		env.FlagsMeta = svecPackFlagsMeta(StateFlagMayResolveBenign|StateFlagHasPrimaryIntID, 0, 200, 25)
		sc.Observe(stateTestObs(v, env))
	}
	var found bool
	for _, s := range sc.Snapshot(1) {
		if s.View != ClusterViewActor || s.Count != 64 {
			continue
		}
		found = true
		if s.UniqueTargets < 50 {
			t.Fatalf("unique targets = %d, want >= 50", s.UniqueTargets)
		}
		if s.IntIDMonotonicRatio < .95 {
			t.Fatalf("monotonic ratio = %g, want >= 0.95", s.IntIDMonotonicRatio)
		}
		if s.Centroid[DimSVecDynSlotNumeric] < .90 {
			t.Fatalf("numeric slot centroid = %g, want >= 0.90", s.Centroid[DimSVecDynSlotNumeric])
		}
		for d := 16; d < 38; d++ {
			if s.Std[d] > .05 {
				t.Fatalf("structural std[%d] = %g, want near zero", d, s.Std[d])
			}
		}
	}
	if !found {
		t.Fatal("IDOR actor cluster not found")
	}
}

func TestStateClusterSoftLSHProxyWave(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	salt := stateTestSalt()
	var base SVec
	base[DimSVecCueSSTIJNDI] = .31
	base[DimSVecEvasionEncoding] = .12
	base[DimSVecAutomationTool] = .80
	for i := 0; i < 8; i++ {
		base[DimSVecClientStackSketch0+i] = float32((i%3)-1) * .5
	}
	for i := 0; i < 40; i++ {
		v := base
		// Small optional-header perturbation that preserves SoftLSH signs.
		if i%7 == 0 {
			v[DimSVecHeaderCountLog] = .45
		}
		meta := ObserveMeta{
			RecordID:    uint64(i + 1),
			TimestampNs: int64(i+1) * int64(2e9),
			TenantSalt:  salt,
			ClientAddr:  netip.AddrFrom4([4]byte{10, byte(i / 250), byte(i % 250), 7}),
		}
		env := StateEnvelope{
			RecordID:      meta.RecordID,
			TimestampNs:   meta.TimestampNs,
			SourceNetKey:  svecSourceNetKey(salt, meta.ClientAddr),
			ExactRouteKey: 0x5555,
			FieldAndValID: uint64(i + 1),
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, StateEncodingURL, 200, 20),
		}
		sc.Observe(stateTestObs(v, env))
	}
	var found bool
	for _, s := range sc.Snapshot(1) {
		if s.View != ClusterViewCampaign || s.Count != 40 {
			continue
		}
		found = true
		if s.UniqueActors < 30 {
			t.Fatalf("campaign unique actors = %d, want >= 30", s.UniqueActors)
		}
		var dispersion float64
		for d := DimSVecClientStackSketch0; d < DimSVecClientStackSketch0+8; d++ {
			x := float64(s.Std[d])
			dispersion += x * x
		}
		if math.Sqrt(dispersion)/math.Sqrt(8) > .12 {
			t.Fatalf("campaign S1 std dispersion = %g, want <= 0.12", math.Sqrt(dispersion)/math.Sqrt(8))
		}
	}
	if !found {
		t.Fatal("campaign proxy wave cluster not found")
	}
}

func TestStateClusterParentChildRouteDeviation(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	parentKey := uint64(0x777788889999aaaa)
	var normal SVec
	normal[DimSVecAuthPresence] = .60
	normal[DimSVecActionMutability] = .70
	normal[DimSVecContainerComplexity] = .60
	normal[DimSVecFocusScalarPurity] = .60
	for i := 0; i < 8; i++ {
		normal[DimSVecClientStackSketch0+i] = float32((i%3)-1) * .6
		normal[DimSVecEndpointSchemaSketch0+i] = float32((i%2)*2-1) * .7
		normal[DimSVecFocusRhythmSketch0+i%4] += float32(i-3) * .2
	}
	normal[DimSVecGenreMarkupHTML] = .90
	outlier := normal
	for i := 0; i < 8; i++ {
		normal[DimSVecEndpointSchemaSketch0+i] = float32((i%2)*2-1) * .7
	}
	// Flip all soft-sketch signs and radical morphology for the rare child.
	for i := 0; i < 8; i++ {
		outlier[DimSVecEndpointSchemaSketch0+i] = -normal[DimSVecEndpointSchemaSketch0+i]
		if outlier[DimSVecEndpointSchemaSketch0+i] == 0 {
			outlier[DimSVecEndpointSchemaSketch0+i] = 1
		}
	}
	for i := 0; i < 4; i++ {
		outlier[DimSVecFocusRhythmSketch0+i] = -normal[DimSVecFocusRhythmSketch0+i] - .4
	}
	outlier[DimSVecFocusQuoteImbalance] = .95
	outlier[DimSVecEvasionEncoding] = .90
	outlier[DimSVecPrimaryRisk] = .80
	// Ensure child key differs by changing endpoint/focus LSH bits.
	if outlier.EndpointSoftLSH() == normal.EndpointSoftLSH() {
		outlier[DimSVecEndpointSchemaSketch0] = -outlier[DimSVecEndpointSchemaSketch0]
	}
	if outlier.FocusSoftLSH() == normal.FocusSoftLSH() {
		outlier[DimSVecFocusRhythmSketch0] = -outlier[DimSVecFocusRhythmSketch0]
	}
	for i := 0; i < 200; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   int64(i+1) * int64(1e9),
			SessionHash:   uint64(1000 + i%40),
			ExactRouteKey: parentKey,
			FieldAndValID: uint64(i + 1),
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 20),
		}
		sc.Observe(stateTestObs(normal, env))
	}
	for i := 0; i < 2; i++ {
		env := StateEnvelope{
			RecordID:      uint64(1000 + i),
			TimestampNs:   int64(201+i) * int64(1e9),
			SessionHash:   uint64(2000 + i),
			ExactRouteKey: parentKey,
			FieldAndValID: uint64(9000 + i),
			FlagsMeta:     svecPackFlagsMeta(StateFlagAlert, 0, 403, 20),
		}
		sc.Observe(stateTestObs(outlier, env))
	}
	var dominant, rare *StateClusterSummary
	snaps := sc.Snapshot(1)
	for i := range snaps {
		s := &snaps[i]
		if s.View != ClusterViewRouteShape || s.ParentRouteKey != parentKey {
			continue
		}
		if s.Count == 200 {
			dominant = s
		} else if s.Count == 2 {
			rare = s
		}
	}
	if dominant == nil || rare == nil {
		t.Fatalf("route child clusters missing: dominant=%v rare=%v", dominant, rare)
	}
	if dominant.Features[DimClusterParentReqShare] <= .90 {
		t.Fatalf("dominant traffic share = %g, want > 0.90", dominant.Features[DimClusterParentReqShare])
	}
	for k := DimClusterParentDevS1; k <= DimClusterParentDevS4; k++ {
		if dominant.Features[k] >= .08 {
			t.Fatalf("dominant cosine deviation[%d] = %g, want < 0.08", k, dominant.Features[k])
		}
	}
	if !dominant.MayResolveBenign {
		t.Fatal("dominant benign child should resolve benign")
	}
	if rare.MayResolveBenign {
		t.Fatal("rare outlier child must not resolve benign")
	}
	maxDev := float32(0)
	for k := DimClusterParentDevS1; k <= DimClusterParentDevS4; k++ {
		if rare.Features[k] > maxDev {
			maxDev = rare.Features[k]
		}
	}
	if maxDev < .10 {
		t.Fatalf("rare outlier parent cosine deviation = %g, want high", maxDev)
	}
}

func TestClusterDilutionLock(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .8
	session := uint64(0x9999)
	for i := 0; i < 100; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   int64(i+1) * int64(1e9),
			SessionHash:   session,
			ExactRouteKey: 0x1010,
			FieldAndValID: uint64(i + 1),
			FlagsMeta:     svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 10),
		}
		sc.Observe(stateTestObs(v, env))
	}
	// Mix in one protocol-anomalous observation that lacks MayResolveBenign.
	bad := v
	env := StateEnvelope{
		RecordID:      101,
		TimestampNs:   int64(101) * int64(1e9),
		SessionHash:   session,
		ExactRouteKey: 0x1010,
		FieldAndValID: 101,
		FlagsMeta:     svecPackFlagsMeta(StateFlagProtocolAnomaly, 0, 200, 10),
	}
	sc.Observe(stateTestObs(bad, env))
	// And a subtle spike that carries MayResolveBenign but violates spike lock.
	spike := v
	spike[DimSVecCueSQLi] = .90
	env = StateEnvelope{
		RecordID:      102,
		TimestampNs:   int64(102) * int64(1e9),
		SessionHash:   session,
		ExactRouteKey: 0x1010,
		FieldAndValID: 102,
		FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10),
	}
	sc.Observe(stateTestObs(spike, env))
	var found bool
	for _, s := range sc.Snapshot(1) {
		if s.View == ClusterViewActor && s.Count >= 100 {
			found = true
			if s.MayResolveBenign {
				t.Fatal("anti-dilution lock failed: MayResolveBenign remained true")
			}
		}
	}
	if !found {
		t.Fatal("dilution actor cluster missing")
	}
}

func TestStateClusterFakeTokenStuffing(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	salt := stateTestSalt()
	addr := netip.MustParseAddr("192.0.2.44")
	ipKey := svecSourceNetKey(salt, addr)
	var v SVec
	v[DimSVecAuthPresence] = .9
	v[DimSVecAutomationTool] = .85
	v[DimSVecBizAuthSensitive] = .9
	v[DimSVecRespErrorAuth] = .85
	for i := 0; i < 40; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   int64(i+1) * int64(1e9),
			SessionHash:   svecMix64(uint64(i+1) * 0x9e3779b97f4a7c15),
			SourceNetKey:  ipKey,
			ExactRouteKey: 0x2222,
			FieldAndValID: uint64(i + 1),
			FlagsMeta:     svecPackFlagsMeta(StateFlagReview, 0, 401, 10),
		}
		sc.Observe(stateTestObs(v, env))
	}
	var maxSess uint32
	for _, s := range sc.Snapshot(1) {
		if s.View == ClusterViewActor && s.MaxSessionsOnIP > maxSess {
			maxSess = s.MaxSessionsOnIP
		}
	}
	if maxSess < 30 {
		t.Fatalf("MaxSessionsOnIP = %d, want >= 30", maxSess)
	}
}

func TestStateClustererFloodBound(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	activeSession := uint64(0xfeedfacecafebeef)

	var base SVec
	base[DimSVecAuthPresence] = .7
	base[DimSVecActionMutability] = .2
	base[DimSVecFocusScalarPurity] = .9
	activeEnv := StateEnvelope{
		SessionHash:   activeSession,
		ExactRouteKey: 0x4242,
		FieldAndValID: 0x5151,
		FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
	}
	for i := 0; i < 50; i++ {
		activeEnv.RecordID = uint64(i + 1)
		activeEnv.TimestampNs = int64(i+1) * int64(1e9)
		sc.Observe(stateTestObs(base, activeEnv))
	}
	activeKey := svecMix64(0x9f66418aa8df5e4e ^ activeSession)
	var seed uint64 = 0x9e3779b97f4a7c15
	next := func() uint64 {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return svecMix64(seed)
	}
	var obs StateObservation
	obs.Vec = func() SQ8SVec { v := base; NormalizeSVecInto(&v, &v); return v.QuantizeSQ8() }()
	obs.Envelope = StateEnvelope{
		ExactRouteKey: 0x7777,
		FieldAndValID: 0x8888,
		FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
	}
	for i := 0; i < 200_000; i++ {
		h := next()
		obs.Envelope.RecordID = uint64(i + 100)
		obs.Envelope.TimestampNs = int64(i+100) * int64(1e6)
		obs.Envelope.SessionHash = h
		obs.Envelope.SourceNetKey = next()
		obs.Envelope.ExactRouteKey = next()
		obs.Envelope.FieldAndValID = next()
		obs.Envelope.PrimaryIntID = 0
		sc.Observe(obs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		sc.Observe(obs)
	}); allocs != 0 {
		t.Fatalf("StateClusterer.Observe allocated %v times after flood", allocs)
	}
	totalActorSets := 0
	for i := range sc.actorShards {
		totalActorSets += len(sc.actorShards[i].sets)
	}
	if totalActorSets > clusterSetCount(cfg.ActorSlots) {
		t.Fatal("actor table grew beyond fixed capacity")
	}
	var activeCount uint32
	for _, s := range sc.Snapshot(0) {
		if s.View == ClusterViewActor && s.Key == activeKey {
			activeCount = s.Count
			break
		}
	}
	if activeCount < 50 {
		t.Fatalf("active 50-hit session evicted: count=%d", activeCount)
	}
	if st := sc.Stats(); st.Evictions == 0 {
		t.Fatal("expected evictions under random flood")
	}
}

func TestStateClustererConcurrentShardedObserveAndSessionBridge(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	sc := NewStateClusterer(cfg)
	const workers = 16
	const perWorker = 60
	const total = workers * perWorker
	var v SVec
	v[DimSVecAuthPresence] = .60
	v[DimSVecActionMutability] = .70
	v[DimSVecResourceGranularity] = .85
	v[DimSVecDynSlotNumeric] = 1
	v[DimSVecRespErrorAuth] = .70
	v[DimSVecEvasionEncoding] = .50
	sessions := make([]uint64, workers)
	for g := 0; g < workers; g++ {
		sessions[g] = uint64(0xabc000 + g + 1)
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		probeActor := svecMix64(0x9f66418aa8df5e4e ^ sessions[0])
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = sc.Snapshot(1)
			_, _ = sc.ParentRouteSummary(0x3333)
			_, _ = sc.InspectCluster(ClusterViewActor, probeActor)
			_ = sc.Stats()
			time.Sleep(100 * time.Microsecond)
		}
	}()

	baseNs := int64(1_700_000_000_000_000_000)
	var writers sync.WaitGroup
	for g := 0; g < workers; g++ {
		writers.Add(1)
		go func(g int) {
			defer writers.Done()
			session := sessions[g]
			route := uint64(0x3333 + g%4)
			for i := 0; i < perWorker; i++ {
				env := StateEnvelope{
					RecordID:      uint64(g*perWorker + i + 1),
					TimestampNs:   baseNs + int64(i)*int64(time.Second) + int64(g)*int64(time.Millisecond),
					SessionHash:   session,
					ExactRouteKey: route,
					FieldAndValID: uint64(g+1)<<32 | uint64(i+1),
					FlagsMeta:     svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 20),
				}
				sc.Observe(stateTestObs(v, env))
			}
		}(g)
	}
	writers.Wait()
	close(stop)
	readers.Wait()

	stats := sc.Stats()
	if stats.Observations != total {
		t.Fatalf("sharded observations = %d, want %d", stats.Observations, total)
	}
	for g := 0; g < workers; g++ {
		actorKey := svecMix64(0x9f66418aa8df5e4e ^ sessions[g])
		sum, ok := sc.InspectCluster(ClusterViewActor, actorKey)
		if !ok {
			t.Fatalf("actor cluster %d not found via InspectCluster", g)
		}
		if sum.Count != perWorker {
			t.Fatalf("actor cluster %d count = %d, want %d", g, sum.Count, perWorker)
		}
		si := sum.ToSessionInfo()
		if si.ReqCount != perWorker || si.UniquePathCount == 0 || si.PostReqCount != perWorker {
			t.Fatalf("SessionInfo bridge mismatch worker %d: %+v", g, si)
		}
	}
	snaps := sc.Snapshot(1)
	var campCount uint32
	for i := range snaps {
		if snaps[i].View == ClusterViewCampaign && snaps[i].Count > campCount {
			campCount = snaps[i].Count
		}
	}
	if campCount != total {
		t.Fatalf("shared campaign cluster count = %d, want %d", campCount, total)
	}
	report := ClusterStateSummaries(snaps, DefaultClusterConfig(SpaceFlow))
	if len(report.Clusters) == 0 && len(snaps) > 0 {
		t.Fatal("ClusterStateSummaries produced no clusters for non-empty summaries")
	}
}

func TestStateClustererContinuousDecayAndSlowAttack(t *testing.T) {
	// Part 1: slow probe sending 1 packet every 20 seconds across 160s must
	// remain a single count==8 cluster with inline detection.
	sc := NewStateClusterer(DefaultStateClusterConfig())
	values := []string{"id", "id'", "id''", "id' AND 1=1", "id' AND 1=2", "id'", "id''", "id'"}
	salt := stateTestSalt()
	session := uint64(0xabcdef12345)
	baseNs := int64(1_700_000_000_000_000_000)
	var last StateLiveAssessment
	for i, raw := range values {
		meta := ObserveMeta{
			RecordID:    uint64(i + 1),
			TimestampNs: baseNs + int64(i+1)*int64(20*time.Second),
			TenantSalt:  salt,
		}
		_, obs := EmbedPayloadSVec([]byte(raw), meta)
		obs.Envelope.SessionHash = session
		obs.Envelope.FlagsMeta = svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10)
		last = sc.ObserveLive(obs)
	}
	actorKey := svecMix64(0x9f66418aa8df5e4e ^ session)
	actorSum, ok := sc.InspectCluster(ClusterViewActor, actorKey)
	if !ok || actorSum.Count != 8 {
		t.Fatalf("slow probe actor count = %d ok=%v, want 8", actorSum.Count, ok)
	}
	if last.Signals&StateSignalBlindProbe == 0 || last.Action != StateActionEscalateBlock {
		t.Fatalf("slow probe inline assessment = signals:%#x action:%d, want BlindProbe/Block", last.Signals, last.Action)
	}

	// Part 2a: stale clusters idle past IdleExpire are omitted from Snapshot.
	cfgExpire := DefaultStateClusterConfig()
	scExpire := NewStateClusterer(cfgExpire)
	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .2
	v[DimSVecResourceGranularity] = .85
	makeObs := func(sess uint64, ts int64, rec uint64) StateObservation {
		env := StateEnvelope{
			RecordID:      rec,
			TimestampNs:   ts,
			SessionHash:   sess,
			ExactRouteKey: 0x4444,
			FieldAndValID: rec,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
		}
		return stateTestObs(v, env)
	}
	sessA := uint64(0x1111)
	targetShard := svecMix64(0x9f66418aa8df5e4e^sessA) & stateShardMask
	var sessB uint64
	for cand := uint64(0x2000); ; cand++ {
		if svecMix64(0x9f66418aa8df5e4e^cand)&stateShardMask == targetShard {
			sessB = cand
			break
		}
	}
	t0 := int64(1_700_000_000_000_000_000)
	scExpire.Observe(makeObs(sessA, t0, 1))
	scExpire.Observe(makeObs(sessB, t0+int64(11*time.Minute), 2))
	keyA := svecMix64(0x9f66418aa8df5e4e ^ sessA)
	keyB := svecMix64(0x9f66418aa8df5e4e ^ sessB)
	var sawA, sawB bool
	for _, s := range scExpire.Snapshot(1) {
		if s.View != ClusterViewActor {
			continue
		}
		if s.Key == keyA {
			sawA = true
		}
		if s.Key == keyB {
			sawB = true
		}
	}
	if sawA || !sawB {
		t.Fatalf("stale actor omission failed: sawStale=%v sawFresh=%v", sawA, sawB)
	}

	// Part 2b: reclaiming idle expired slots counts ExpiredReclaims, not Evictions.
	scReclaim := NewStateClusterer(cfgExpire)
	scReclaim.Observe(makeObs(sessA, t0, 1))
	scReclaim.Observe(makeObs(sessA, t0+int64(11*time.Minute), 2))
	stReclaim := scReclaim.Stats()
	if stReclaim.ExpiredReclaims == 0 || stReclaim.Evictions != 0 {
		t.Fatalf("idle reclaim stats: expired=%d evictions=%d, want expired>0 evictions=0",
			stReclaim.ExpiredReclaims, stReclaim.Evictions)
	}
	reclaimSum, ok := scReclaim.InspectCluster(ClusterViewActor, keyA)
	if !ok || reclaimSum.Count != 1 {
		t.Fatalf("reclaimed actor = %d ok=%v, want fresh count 1", reclaimSum.Count, ok)
	}

	// Part 3: lazy half-life decay lets fresh active traffic displace dormant
	// high-count 6-minute-old noise without Reset().
	cfgDecay := DefaultStateClusterConfig()
	cfgDecay.HalfLife = 2 * time.Minute
	cfgDecay.IdleExpire = 10 * time.Minute
	scDecay := NewStateClusterer(cfgDecay)
	const setBitsMask = uint64(stateShardMask | (31 << stateShardBits))
	sess0 := uint64(0x5000)
	targetBits := svecMix64(0x9f66418aa8df5e4e^sess0) & setBitsMask
	sessions := []uint64{sess0}
	for cand := uint64(0x5001); len(sessions) < 5; cand++ {
		if svecMix64(0x9f66418aa8df5e4e^cand)&setBitsMask == targetBits {
			sessions = append(sessions, cand)
		}
	}
	// Old slot: 16 hits at t0.
	for j := 0; j < 16; j++ {
		scDecay.Observe(makeObs(sessions[0], t0+int64(j)*int64(time.Millisecond), uint64(100+j)))
	}
	// Three newer slots: 3 hits each at t0+5m.
	tNew := t0 + int64(5*time.Minute)
	for k := 1; k <= 3; k++ {
		for j := 0; j < 3; j++ {
			scDecay.Observe(makeObs(sessions[k], tNew+int64(k*10+j)*int64(time.Millisecond), uint64(200+k*10+j)))
		}
	}
	// Fresh traffic at t0+6m+2s: old count16 decayed 3 halves -> eff 2,
	// newer slots at 1m old remain eff 3, so decayed old noise is displaced.
	tFresh := t0 + int64(6*time.Minute) + int64(2*time.Second)
	for j := 0; j < 6; j++ {
		scDecay.Observe(makeObs(sessions[4], tFresh+int64(j)*int64(time.Second), uint64(300+j)))
	}
	freshKey := svecMix64(0x9f66418aa8df5e4e ^ sessions[4])
	oldKey := svecMix64(0x9f66418aa8df5e4e ^ sessions[0])
	freshSum, ok := scDecay.InspectCluster(ClusterViewActor, freshKey)
	if !ok || freshSum.Count != 6 {
		t.Fatalf("fresh actor count = %d ok=%v, want 6", freshSum.Count, ok)
	}
	if _, ok := scDecay.InspectCluster(ClusterViewActor, oldKey); ok {
		t.Fatal("decayed dormant high-count noise was not displaced")
	}
	if stDecay := scDecay.Stats(); stDecay.Evictions == 0 {
		t.Fatal("expected an eviction when displacing dormant noise")
	}
}

func TestStateClustererDecayPreservesDiversityDenominator(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	cfg.HalfLife = 2 * time.Minute
	cfg.IdleExpire = 10 * time.Minute
	cfg.DisableDecay = false
	sc := NewStateClusterer(cfg)

	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .2
	v[DimSVecResourceGranularity] = .85

	session := uint64(0x777788889999aaaa)
	baseNs := int64(1_700_000_000_000_000_000)
	routes := []uint64{0x1010101010101010, 0x2020202020202020, 0x3030303030303030}
	rec := uint64(1)
	for i := 0; i < 30; i++ {
		route := routes[i%len(routes)]
		env := StateEnvelope{
			RecordID:      rec,
			TimestampNs:   baseNs + int64(i)*int64(time.Millisecond),
			SessionHash:   session,
			ExactRouteKey: route,
			FieldAndValID: rec,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
		}
		sc.Observe(stateTestObs(v, env))
		rec++
	}
	laterNs := baseNs + int64(6*time.Minute)
	env := StateEnvelope{
		RecordID:      rec,
		TimestampNs:   laterNs,
		SessionHash:   session,
		ExactRouteKey: routes[0],
		FieldAndValID: rec,
		FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
	}
	sc.Observe(stateTestObs(v, env))

	actorKey := svecMix64(0x9f66418aa8df5e4e ^ session)
	sum, ok := sc.InspectCluster(ClusterViewActor, actorKey)
	if !ok {
		t.Fatal("actor cluster missing after decayed observation")
	}
	if sum.Count >= 10 {
		t.Fatalf("decayed Count=%d, want <10", sum.Count)
	}
	if sum.TotalCount != 31 {
		t.Fatalf("TotalCount=%d, want 31", sum.TotalCount)
	}
	if sum.UniqueRoutes != 3 {
		t.Fatalf("UniqueRoutes=%d, want 3", sum.UniqueRoutes)
	}
	if got := sum.Features[DimClusterRouteDiversity]; got > 0.15 {
		t.Fatalf("DimClusterRouteDiversity=%v, want <=0.15 (3/31)", got)
	}
}

func typeContainsPointers(rt reflect.Type) bool {
	switch rt.Kind() {
	case reflect.Ptr, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func,
		reflect.Interface, reflect.UnsafePointer, reflect.String:
		return true
	case reflect.Struct:
		for i := 0; i < rt.NumField(); i++ {
			if typeContainsPointers(rt.Field(i).Type) {
				return true
			}
		}
	case reflect.Array:
		return typeContainsPointers(rt.Elem())
	}
	return false
}

func TestStateClustererZeroAllocAndValueOnlyAssessment(t *testing.T) {
	if typeContainsPointers(reflect.TypeOf(StateLiveAssessment{})) {
		t.Fatal("StateLiveAssessment must contain zero pointers")
	}
	sc := NewStateClusterer(DefaultStateClusterConfig())
	salt := stateTestSalt()
	var v SVec
	v[DimSVecAuthPresence] = .7
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .9
	obs := StateObservation{
		Vec: func() SQ8SVec { vv := v; NormalizeSVecInto(&vv, &vv); return vv.QuantizeSQ8() }(),
		Envelope: StateEnvelope{
			RecordID:      1,
			TimestampNs:   1_700_000_000_000_000_000,
			SessionHash:   0x1234,
			SourceNetKey:  svecSourceNetKey(salt, netip.MustParseAddr("203.0.113.9")),
			ExactRouteKey: 0x5678,
			FieldAndValID: 0x9abc,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
		},
	}
	sc.ObserveLive(obs)
	if allocs := testing.AllocsPerRun(500, func() {
		obs.Envelope.TimestampNs += int64(time.Millisecond)
		sc.Observe(obs)
	}); allocs != 0 {
		t.Fatalf("StateClusterer.Observe allocated %v times", allocs)
	}
	if allocs := testing.AllocsPerRun(500, func() {
		obs.Envelope.TimestampNs += int64(time.Millisecond)
		sc.ObserveLive(obs)
	}); allocs != 0 {
		t.Fatalf("StateClusterer.ObserveLive allocated %v times", allocs)
	}
}

func TestStateClustererInlineReviewAutoResolveBenign(t *testing.T) {
	sc := NewStateClusterer(DefaultStateClusterConfig())
	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .2
	v[DimSVecResourceGranularity] = .85
	v[DimSVecFocusScalarPurity] = .9
	t0 := int64(1_700_000_000_000_000_000)
	baseFlags := svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 10)
	var justResolved int
	for i := 0; i < 4; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   t0 + int64(i)*int64(time.Second),
			SessionHash:   uint64(0x100 + i),
			ExactRouteKey: 0x8888,
			FieldAndValID: uint64(i + 1),
			FlagsMeta:     baseFlags,
		}
		a := sc.ObserveLive(stateTestObs(v, env))
		if a.JustResolvedBenign {
			justResolved++
		}
		if i < 2 && a.Action == StateActionAutoResolveBenign {
			t.Fatalf("benign auto-resolved before 3 actors at i=%d", i)
		}
		if i >= 2 {
			if !a.RouteMayResolveBenign || a.Action != StateActionAutoResolveBenign || a.Signals != 0 {
				t.Fatalf("review benign i=%d assess=%+v, want inline AutoResolveBenign", i, a)
			}
		}
	}
	if justResolved != 1 {
		t.Fatalf("JustResolvedBenign fired %d times, want 1", justResolved)
	}
	// Alert observations can never auto-resolve.
	alertEnv := StateEnvelope{
		RecordID:      99,
		TimestampNs:   t0 + int64(10*time.Second),
		SessionHash:   0x999,
		ExactRouteKey: 0x8888,
		FieldAndValID: 99,
		FlagsMeta:     svecPackFlagsMeta(StateFlagAlert|StateFlagReview, 0, 200, 10),
	}
	if a := sc.ObserveLive(stateTestObs(v, alertEnv)); a.Action == StateActionAutoResolveBenign {
		t.Fatalf("alert observation auto-resolved benign: %+v", a)
	}
}

func TestStateMomentsStreamingStats(t *testing.T) {
	var card cardinalitySketch64
	for i := 0; i < 64; i++ {
		card.Add(svecMix64(uint64(i + 1)))
	}
	if c := card.Count(); c < 50 || c > 80 {
		t.Fatalf("cardinality 64 distinct = %d", c)
	}
	if c := (&cardinalitySketch64{}).Count(); c != 0 {
		t.Fatalf("empty cardinality = %d", c)
	}
	for z := 0; z <= 7; z++ {
		var s cardinalitySketch64
		s.bits = (uint64(1) << uint(z)) - 1
		want := uint32(math.Round(-64.0 * math.Log(1.0-float64(z)/64.0)))
		if got := s.Count(); got != want {
			t.Fatalf("cardinality z=%d fast-path=%d want=%d", z, got, want)
		}
	}
	var timing welfordTiming
	start := int64(1_000_000_000)
	for i := 0; i < 10; i++ {
		timing.Add(start + int64(i)*int64(1e9))
	}
	if math.Abs(float64(timing.MeanMs()-1000)) > 1 {
		t.Fatalf("mean IAT = %g", timing.MeanMs())
	}
	if timing.CV() > .01 {
		t.Fatalf("regular IAT CV = %g", timing.CV())
	}
	if timing.Regularity() < .95 {
		t.Fatalf("regularity = %g", timing.Regularity())
	}
	var m svecMoments
	a := SVec{0: 1, 1: .5, 8: 1}
	b := SVec{0: 1, 1: 1.0, 8: 0}
	m.Update(&a)
	m.Update(&b)
	if m.count != 2 || math.Abs(float64(m.StdSVec()[1]-.25)) > .01 {
		t.Fatalf("moments std[1] = %g count=%d", m.StdSVec()[1], m.count)
	}
	if m.PeakSVec()[1] != 1.0 {
		t.Fatalf("peak[1] = %g", m.PeakSVec()[1])
	}
	if cos := SVecSubspaceCosine(&a, &b, 8, 8); math.Abs(float64(cos)) > 1e-6 {
		t.Fatalf("orthogonal subspace cosine = %g", cos)
	}
}

func BenchmarkStateClustererObserve(b *testing.B) {
	sc := NewStateClusterer(DefaultStateClusterConfig())
	salt := stateTestSalt()
	var v SVec
	v[DimSVecAuthPresence] = .7
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .9
	NormalizeSVecInto(&v, &v)
	obs := StateObservation{
		Vec: v.QuantizeSQ8(),
		Envelope: StateEnvelope{
			RecordID:      1,
			TimestampNs:   1_700_000_000_000_000_000,
			SessionHash:   0x1234,
			SourceNetKey:  svecSourceNetKey(salt, netip.MustParseAddr("203.0.113.9")),
			ExactRouteKey: 0x5678,
			FieldAndValID: 0x9abc,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
		},
	}
	for i := 0; i < 8; i++ {
		obs.Envelope.TimestampNs += 10_000_000
		sc.Observe(obs)
	}
	b.ReportAllocs()
	b.SetBytes(int64(128))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		obs.Envelope.TimestampNs += 10_000_000
		sc.Observe(obs)
	}
}

func TestStateClusterParentBaselineNotEmitted(t *testing.T) {
	sc := NewStateClusterer(DefaultStateClusterConfig())
	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .2
	v[DimSVecFocusScalarPurity] = .8
	for i := 0; i < 100; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   int64(i+1) * int64(1e9),
			SessionHash:   uint64(1000 + i%5),
			ExactRouteKey: 0x3141592653589793,
			FieldAndValID: 0x2718,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
		}
		sc.Observe(stateTestObs(v, env))
	}
	snaps := sc.Snapshot(1)
	var routeShapes int
	var child StateClusterSummary
	for _, s := range snaps {
		if s.View == ClusterViewRouteShape {
			routeShapes++
			child = s
		}
	}
	if routeShapes != 1 {
		t.Fatalf("route-shape summaries = %d, want exactly 1", routeShapes)
	}
	if child.Count != 100 || child.ParentRouteKey == 0 {
		t.Fatalf("child summary count=%d parent=%x", child.Count, child.ParentRouteKey)
	}
	base, ok := sc.ParentRouteSummary(child.ParentRouteKey)
	if !ok || base.Count != 100 || base.View != ClusterViewRouteShape || base.ParentRouteKey != 0 {
		t.Fatalf("ParentRouteSummary = %+v ok=%v", base, ok)
	}
}

func TestStateClusterZeroSubspaceDeviation(t *testing.T) {
	sc := NewStateClusterer(DefaultStateClusterConfig())
	for i := 0; i < 3; i++ {
		meta := ObserveMeta{RecordID: uint64(i + 1), TimestampNs: int64(i+1) * int64(1e9)}
		_, obs := EmbedPayloadSVec([]byte("hello world report draft"), meta)
		obs.Envelope.SessionHash = 0x7777
		obs.Envelope.FlagsMeta = svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10)
		sc.Observe(obs)
	}
	var found bool
	for _, s := range sc.Snapshot(1) {
		if s.View == ClusterViewRouteShape && s.ParentRouteKey != 0 && s.Count >= 2 {
			found = true
			if s.Features[DimClusterParentDevS1] != 0 {
				t.Fatalf("zero S1 child/parent deviation = %g, want 0", s.Features[DimClusterParentDevS1])
			}
			if s.Features[DimClusterParentDevS2] != 0 {
				t.Fatalf("zero S2 child/parent deviation = %g, want 0", s.Features[DimClusterParentDevS2])
			}
		}
	}
	if !found {
		t.Fatal("standalone payload child route cluster not found")
	}
}

func TestStateClusterDilutionPermutationInvariance(t *testing.T) {
	run := func(vals []float64) bool {
		sc := NewStateClusterer(DefaultStateClusterConfig())
		var base SVec
		base[DimSVecAuthPresence] = .6
		base[DimSVecActionMutability] = .2
		base[DimSVecFocusScalarPurity] = .8
		for i, cue := range vals {
			v := base
			v[DimSVecCueSQLi] = float32(cue)
			env := StateEnvelope{
				RecordID:      uint64(i + 1),
				TimestampNs:   int64(i+1) * int64(1e9),
				SessionHash:   uint64(100 + i%5),
				ExactRouteKey: 0x2468ace013579bdf,
				FieldAndValID: uint64(i + 1),
				FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10),
			}
			sc.Observe(stateTestObs(v, env))
		}
		for _, s := range sc.Snapshot(1) {
			if s.View == ClusterViewRouteShape && s.Count == uint32(len(vals)) {
				return s.MayResolveBenign
			}
		}
		t.Fatalf("route child cluster for %d observations not found", len(vals))
		return false
	}
	expA := make([]float64, 20)
	expA[0] = 0
	for i := 1; i < len(expA); i++ {
		expA[i] = .72
	}
	expB := make([]float64, 20)
	for i := 0; i < len(expB)-1; i++ {
		expB[i] = .72
	}
	if !run(expA) {
		t.Fatal("permutation A [0, 0.72x19] should remain benign")
	}
	if !run(expB) {
		t.Fatal("permutation B [0.72x19, 0] should remain benign")
	}
	expC := make([]float64, 100)
	expC[len(expC)-1] = .90
	if run(expC) {
		t.Fatal("1 spike .90 diluted by 99 zero cues must lock benign resolution")
	}
}

func TestStateSummaryExactStatusCountersBridge(t *testing.T) {
	build := func(statuses []int) StateClusterSummary {
		sc := NewStateClusterer(DefaultStateClusterConfig())
		var v SVec
		v[DimSVecAuthPresence] = .6
		v[DimSVecActionMutability] = .2
		v[DimSVecResourceGranularity] = .85
		for i, status := range statuses {
			env := StateEnvelope{
				RecordID:      uint64(i + 1),
				TimestampNs:   int64(i+1) * int64(1e9),
				SessionHash:   0x1234,
				ExactRouteKey: 0x9999,
				FieldAndValID: uint64(i + 1),
				FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, status, 10),
			}
			sc.Observe(stateTestObs(v, env))
		}
		for _, s := range sc.Snapshot(1) {
			if s.View == ClusterViewActor && s.Count == uint32(len(statuses)) {
				return s
			}
		}
		t.Fatal("actor summary not found")
		return StateClusterSummary{}
	}
	s := build([]int{200, 200, 200, 200, 200, 200, 404, 404, 404, 404})
	si := s.ToSessionInfo()
	if si.Status4xxCount != 4 || si.Status5xxCount != 0 {
		t.Fatalf("4x404 status counters = 4xx:%d 5xx:%d", si.Status4xxCount, si.Status5xxCount)
	}
	if si.AuthFailStreak != 0 {
		t.Fatalf("404s reported AuthFailStreak=%d, want 0", si.AuthFailStreak)
	}
	s = build([]int{401, 401, 401, 401})
	si = s.ToSessionInfo()
	if si.Status4xxCount != 4 || si.AuthFailStreak != 4 {
		t.Fatalf("4x401 bridge = 4xx:%d auth:%d", si.Status4xxCount, si.AuthFailStreak)
	}
	// Fallback for synthetic summaries with no exact counters.
	syn := StateClusterSummary{Count: 10}
	syn.Centroid[DimSVecRespErrorAuth] = .70
	si = syn.ToSessionInfo()
	if si.Status4xxCount != 7 {
		t.Fatalf("synthetic fallback Status4xxCount = %d, want 7", si.Status4xxCount)
	}
}

func TestStateClusterParameterlessSkipsZeroIDs(t *testing.T) {
	sc := NewStateClusterer(DefaultStateClusterConfig())
	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .15
	for i := 0; i < 4; i++ {
		env := StateEnvelope{
			RecordID:      uint64(i + 1),
			TimestampNs:   int64(i+1) * int64(1e9),
			SessionHash:   0x4321,
			ExactRouteKey: 0x1111,
			FieldAndValID: 0,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10),
		}
		sc.Observe(stateTestObs(v, env))
	}
	for _, s := range sc.Snapshot(1) {
		if s.View == ClusterViewActor && s.Count == 4 {
			if s.UniqueFocusVals != 0 || s.UniqueTargets != 0 {
				t.Fatalf("parameterless summary ufv=%d targets=%d, want 0/0", s.UniqueFocusVals, s.UniqueTargets)
			}
			return
		}
	}
	t.Fatal("parameterless actor summary missing")
}

func TestSVecMomentsParallelWelfordMergeExact(t *testing.T) {
	var vectors [20]SVec
	for i := range vectors {
		for d := 0; d < DimSVec; d++ {
			x := float64(i+1)*0.37 + float64(d)*0.11
			vectors[i][d] = float32(math.Sin(x) * 0.8)
		}
		switch i % 4 {
		case 0:
			vectors[i][DimSVecAuthPresence] = 0.9
		case 1:
			vectors[i][DimSVecCueSQLi] = 0.7
		case 2:
			vectors[i][DimSVecGenreProse] = 0.95
		}
	}
	var sequential svecMoments
	for i := range vectors {
		sequential.Update(&vectors[i])
	}
	var left, right svecMoments
	for i := 0; i < 7; i++ {
		left.Update(&vectors[i])
	}
	for i := 7; i < 20; i++ {
		right.Update(&vectors[i])
	}
	left.Merge(&right)
	if left.count != sequential.count {
		t.Fatalf("merged count=%d sequential=%d", left.count, sequential.count)
	}
	centA, centB := left.CentroidSVec(), sequential.CentroidSVec()
	stdA, stdB := left.StdSVec(), sequential.StdSVec()
	peakA, peakB := left.PeakSVec(), sequential.PeakSVec()
	for d := 0; d < DimSVec; d++ {
		if diff := math.Abs(float64(centA[d] - centB[d])); diff > 1e-5 {
			t.Fatalf("centroid[%d] merge diff=%g", d, diff)
		}
		if diff := math.Abs(float64(stdA[d] - stdB[d])); diff > 1e-5 {
			t.Fatalf("std[%d] merge diff=%g", d, diff)
		}
		if diff := math.Abs(float64(peakA[d] - peakB[d])); diff > 1e-5 {
			t.Fatalf("peak[%d] merge diff=%g", d, diff)
		}
	}
	// Cardinality sketch exact union and timing merge sanity.
	var ca, cb cardinalitySketch64
	for i := 0; i < 10; i++ {
		ca.Add(svecMix64(uint64(i)))
	}
	for i := 5; i < 15; i++ {
		cb.Add(svecMix64(uint64(i)))
	}
	var cu cardinalitySketch64
	for i := 0; i < 15; i++ {
		cu.Add(svecMix64(uint64(i)))
	}
	ca.Merge(&cb)
	if ca.bits != cu.bits {
		t.Fatal("cardinality sketch union bits mismatch")
	}
	for i := range ca.regs {
		if ca.regs[i] != cu.regs[i] {
			t.Fatalf("cardinality sketch union reg[%d]=%d want %d", i, ca.regs[i], cu.regs[i])
		}
	}
	var ta, tb welfordTiming
	start := int64(1_000_000_000)
	for i := 0; i < 7; i++ {
		ta.Add(start + int64(i)*int64(250*time.Millisecond))
	}
	for i := 8; i < 20; i++ {
		tb.Add(start + int64(i)*int64(250*time.Millisecond))
	}
	ta.Merge(&tb)
	if ta.count != 17 {
		t.Fatalf("timing merged count=%d want 17", ta.count)
	}
	if math.Abs(ta.mean-250) > 1e-3 || math.Abs(ta.m2) > 1e-3 {
		t.Fatalf("timing merged mean=%g m2=%g want 250/0", ta.mean, ta.m2)
	}
}

func TestClusterDimSpecsCompletenessAndMonotonicity(t *testing.T) {
	specs := AllClusterDimSpecs()
	if len(specs) != ClusterFeatureDim || len(specs) != DimClusterVec || len(specs) != 96 {
		t.Fatalf("AllClusterDimSpecs length=%d want 96", len(specs))
	}
	validGroups := map[string]bool{
		"c_mean_s1": true, "c_mean_s2": true, "c_mean_s3": true, "c_mean_s4": true,
		"c_jitter": true, "c_sketch_disp": true, "c_peak_cue": true, "c_spike_cue": true,
		"c_parent_dev": true, "c_relational": true, "c_timing": true,
	}
	seenNames := make(map[string]struct{}, len(specs))
	for i := range specs {
		sp := specs[i]
		if sp.Index != i {
			t.Fatalf("spec[%d].Index = %d", i, sp.Index)
		}
		if sp.Name == "" || sp.CNName == "" || sp.Group == "" || sp.Description == "" {
			t.Fatalf("spec[%d] has empty metadata: %+v", i, sp)
		}
		if _, dup := seenNames[sp.Name]; dup {
			t.Fatalf("duplicate cluster dim name %q", sp.Name)
		}
		seenNames[sp.Name] = struct{}{}
		if sp.Monotonic < -1 || sp.Monotonic > 1 {
			t.Fatalf("spec[%d] invalid monotonic=%d", i, sp.Monotonic)
		}
		if !validGroups[sp.Group] {
			t.Fatalf("spec[%d] unknown group %q", i, sp.Group)
		}
		if sp.Kind != InterpWhiteBox && sp.Kind != InterpGreyBox && sp.Kind != InterpOpaque {
			t.Fatalf("spec[%d] invalid kind %q", i, sp.Kind)
		}
		for _, r := range sp.Name {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
				t.Fatalf("spec[%d] name %q is not clean snake_case", i, sp.Name)
			}
		}
	}
	if DimClusterMeanAuthPresence != 0 || DimClusterMeanRespLeakAmpRTT != 43 ||
		DimClusterStdFocusScalarPurity != 44 || DimClusterStdMaxAttackCue != 56 ||
		DimClusterDispClientSketch != 57 || DimClusterDispFocusSketch != 59 ||
		DimClusterPeakCueSQLi != 60 || DimClusterPeakCueNoSQLPromptAuth != 67 ||
		DimClusterSpikeCueSQLi != 68 || DimClusterSpikeCueNoSQLPromptAuth != 75 ||
		DimClusterParentDevS1 != 76 || DimClusterParentDevS4 != 79 ||
		DimClusterParentReqShare != 80 || DimClusterTimingBeaconAICadence != 95 {
		t.Fatal("cluster dimension boundary constants do not match 96d schema")
	}
	wantJitter := [12]int{
		DimSVecFocusScalarPurity,
		DimSVecFocusProseNat,
		DimSVecFocusLenLog,
		DimSVecFocusEntropy,
		DimSVecFocusSymbolDensity,
		DimSVecFocusQuoteImbalance,
		DimSVecFocusBracketDepth,
		DimSVecEvasionEncoding,
		DimSVecParamCountLog,
		DimSVecPrimaryRisk,
		DimSVecRespErrorAuth,
		DimSVecRespLeakAmpRTT,
	}
	if clusterJitterDims != wantJitter {
		t.Fatalf("clusterJitterDims=%v want %v", clusterJitterDims, wantJitter)
	}

	var cent, std, peak SVec
	for d := 0; d < DimSVec; d++ {
		cent[d] = float32(d+1) * 0.01
		std[d] = float32((d+3)%5) * 0.07
		peak[d] = cent[d] + float32((d+2)%4)*0.05
	}
	summary := StateClusterSummary{
		Count:               13,
		UniqueActors:        7,
		UniqueRoutes:        5,
		UniqueTargets:       6,
		UniqueFocusVals:     4,
		MaxSessionsOnIP:     3,
		IntIDMonotonicRatio: .6,
		AlertCount:          2,
		ReviewCount:         3,
		MayResolveBenign:    true,
		Centroid:            cent,
		Std:                 std,
		Peak:                peak,
	}
	var parent SVec
	for d := 0; d < DimSVec; d++ {
		parent[d] = float32((d%5)+1) * .2
	}
	var timing welfordTiming
	t0 := int64(1_000_000_000)
	timing.Add(t0)
	for i := 1; i <= 10; i++ {
		timing.Add(t0 + int64(i)*int64(time.Second))
	}
	f := svecBuildClusterVec(&summary, timing, StateEncodingMask(0x0F), &parent, true, 100, 20)
	near := func(got, want float32, label string) {
		if diff := math.Abs(float64(got - want)); diff > 1e-4 {
			t.Fatalf("%s = %g want %g", label, got, want)
		}
	}
	for i, d := range clusterWhiteBoxDims {
		near(f[DimClusterMeanAuthPresence+i], cent[d], "mean whitebox")
	}
	near(f[DimClusterMeanRespLeakAmpRTT], cent[DimSVecRespLeakAmpRTT], "mean resp leak amp rtt")
	for i, d := range clusterJitterDims {
		near(f[DimClusterStdFocusScalarPurity+i], svecClamp01f(std[d]), "std jitter")
	}
	near(f[DimClusterStdFocusProseNat], svecClamp01f(std[DimSVecFocusProseNat]), "std focus prose nat")
	near(f[DimClusterStdParamCountLog], svecClamp01f(std[DimSVecParamCountLog]), "std param count log")
	maxCueStd := float32(0)
	for d := DimSVecCueSQLi; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if std[d] > maxCueStd {
			maxCueStd = std[d]
		}
	}
	near(f[DimClusterStdMaxAttackCue], svecClamp01f(maxCueStd), "std max attack cue")
	near(f[DimClusterDispClientSketch], svecBlockStdDispersion(&std, DimSVecClientStackSketch0, DimSVecClientStackSketchCnt), "disp client")
	near(f[DimClusterDispEndpointSketch], svecBlockStdDispersion(&std, DimSVecEndpointSchemaSketch0, DimSVecEndpointSchemaSketchCnt), "disp endpoint")
	near(f[DimClusterDispFocusSketch], svecBlockStdDispersion(&std, DimSVecFocusRhythmSketch0, DimSVecFocusRhythmSketchCnt), "disp focus")
	for i := 0; i < 8; i++ {
		near(f[DimClusterPeakCueSQLi+i], svecClamp01f(peak[DimSVecCueSQLi+i]), "peak cue")
		near(f[DimClusterSpikeCueSQLi+i], svecClamp01(float64(peak[DimSVecCueSQLi+i]-cent[DimSVecCueSQLi+i])), "spike cue")
	}
	for k := 0; k < 4; k++ {
		near(f[DimClusterParentDevS1+k], svecSubspaceDeviation(&cent, &parent, k*16, 16), "parent dev")
	}
	near(f[DimClusterParentReqShare], .13, "parent req share")
	near(f[DimClusterParentActorShare], .35, "parent actor share")
	near(f[DimClusterVolumeLog], svecClamp01(math.Log1p(13)/math.Log1p(clusterVolumeLogScale)), "volume log")
	near(f[DimClusterRouteDiversity], svecClamp01(5.0/13.0), "route diversity")
	near(f[DimClusterTargetDiversity], svecClamp01(6.0/13.0), "target diversity")
	near(f[DimClusterFocusValDiversity], svecClamp01(4.0/13.0), "focus diversity")
	near(f[DimClusterActorSpreadLog], svecClamp01(math.Log1p(7)/math.Log1p(clusterActorLogScale)), "actor spread")
	near(f[DimClusterSharedIPSessionLog], svecClamp01(math.Log1p(3)/math.Log1p(clusterSharedIPSessionLogScale)), "shared IP")
	near(f[DimClusterIntIDMonotonicity], .6, "monotonicity")
	near(f[DimClusterAlertRatio], svecClamp01(2.0/13.0), "alert ratio")
	near(f[DimClusterReviewRatio], svecClamp01(3.0/13.0), "review ratio")
	near(f[DimClusterAllMayResolveBenign], 1.0, "all may resolve benign")
	near(f[DimClusterEncodingDiversity], .5, "encoding diversity")
	near(f[DimClusterIATMeanLog], svecClamp01(math.Log1p(float64(timing.MeanMs()))/math.Log1p(clusterIATScaleMs)), "IAT mean log")
	near(f[DimClusterIATRegularity], timing.Regularity(), "IAT regularity")
	wantCadence := timing.JitterBeacon()
	if aic := timing.AICadenceRatio(); aic > wantCadence {
		wantCadence = aic
	}
	near(f[DimClusterTimingBeaconAICadence], wantCadence, "timing beacon/AI cadence")
}

func TestStateClusterLargeCapacityLocatorNoOverflow(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	cfg.RouteChildSlots = 1 << 20
	cfg.CampaignSlots = 1 << 20
	sc := NewStateClusterer(cfg)
	got := sc.Config()
	if got.RouteChildSlots != 1<<20 || got.CampaignSlots != 1<<20 {
		t.Fatalf("large capacity config not preserved: child=%d campaign=%d", got.RouteChildSlots, got.CampaignSlots)
	}
	for i := 0; i < stateShardCount; i++ {
		if sc.routeShards[i].childSetBits != 11 || sc.campShards[i].setBits != 11 {
			t.Fatalf("shard %d locator setBits child=%d campaign=%d want 11", i,
				sc.routeShards[i].childSetBits, sc.campShards[i].setBits)
		}
		if stateShardBits+int(sc.routeShards[i].childSetBits) <= 16 ||
			sc.routeShards[i].childLocatorMask != (uint64(1)<<17)-1 ||
			sc.campShards[i].locatorMask != (uint64(1)<<17)-1 {
			t.Fatalf("shard %d locator width/mask mismatch: bits=%d childMask=%x campMask=%x", i,
				sc.routeShards[i].childSetBits, sc.routeShards[i].childLocatorMask, sc.campShards[i].locatorMask)
		}
	}
	flagsFor := func(seed uint64) StateFlags {
		r := svecMix64(seed ^ 0xc2b2ae3d27d4eb4f)
		if (r>>9)&1 != 0 {
			return StateFlagMayResolveBenign | StateFlagAlert
		}
		return StateFlagMayResolveBenign | StateFlagReview
	}
	vecFor := func(seed uint64) SVec {
		var v SVec
		r := svecMix64(seed ^ 0xa5a5a5a5deadbeef)
		auto := float32(.20)
		switch r % 3 {
		case 1:
			auto = .55
		case 2:
			auto = .92
		}
		loc := float32(.30)
		switch (r >> 4) % 3 {
		case 1:
			loc = .55
		case 2:
			loc = .85
		}
		mut := float32(.20)
		if (r>>8)&1 != 0 {
			mut = .70
		}
		v[DimSVecAuthPresence] = .70
		v[DimSVecBrowserNegotiation] = .40
		v[DimSVecAutomationTool] = auto
		v[DimSVecTLSStackCoherence] = .30
		v[DimSVecActionMutability] = mut
		v[DimSVecResourceGranularity] = .80
		v[DimSVecFocusScalarPurity] = .60
		v[DimSVecFocusLocRole] = loc
		v[DimSVecPrimaryRisk] = .10
		v[DimSVecRespErrorAuth] = .05
		for i := 0; i < 8; i++ {
			h := svecMix64(seed*0x9e3779b97f4a7c15 + uint64(i+1)*0xbf58476d1ce4e5b9)
			val := float32(int64(h>>33)%2001-1000) / 1000.0
			if val == 0 {
				val = .01
			}
			v[DimSVecClientStackSketch0+i] = val
			h2 := svecMix64(h ^ 0xd6e8feb86659fd93)
			val2 := float32(int64(h2>>33)%2001-1000) / 1000.0
			if val2 == 0 {
				val2 = -.01
			}
			v[DimSVecEndpointSchemaSketch0+i] = val2
		}
		for i := 0; i < 4; i++ {
			h := svecMix64(seed*0x94d049bb133111eb + uint64(i+7)*0xbf58476d1ce4e5b9)
			val := float32(int64(h>>33)%2001-1000) / 1000.0
			if val == 0 {
				val = .01
			}
			v[DimSVecFocusRhythmSketch0+i] = val
		}
		topCue := int(seed % 9)
		if topCue < 8 {
			v[DimSVecCueSQLi+topCue] = .20 + float32(topCue)*.005
		}
		return v
	}
	campAnchorFor := func(dv SVec, flags StateFlags) (uint64, int) {
		maxCue := dv[DimSVecCueSQLi]
		topCue := 0
		for i := 1; i < 8; i++ {
			c := dv[DimSVecCueSQLi+i]
			if c > maxCue {
				maxCue = c
				topCue = i
			}
		}
		if maxCue < cfg.CampaignMinCue {
			topCue = 8
		}
		auto := dv[DimSVecAutomationTool]
		autoTier := uint64(0)
		if auto >= cfg.SignalPolicy.CampaignAutoTier2 {
			autoTier = 2
		} else if auto >= cfg.SignalPolicy.CampaignAutoTier1 {
			autoTier = 1
		}
		loc := dv[DimSVecFocusLocRole]
		locTier := uint64(0)
		if loc > cfg.SignalPolicy.CampaignLocationTier2 {
			locTier = 2
		} else if loc > cfg.SignalPolicy.CampaignLocationTier1 {
			locTier = 1
		}
		mutTier := uint64(0)
		if dv[DimSVecActionMutability] >= cfg.SignalPolicy.CampaignMutabilityTier {
			mutTier = 1
		}
		alertTier := uint64(0)
		if flags&StateFlagAlert != 0 {
			alertTier = 1
		}
		anchor := svecMix64(0x517cc1b727220a95 ^ (uint64(topCue) | (autoTier << 4) |
			(locTier << 6) | (mutTier << 8) | (alertTier << 9)))
		return anchor, topCue
	}
	t0 := int64(1_700_000_000_000_000_000)
	const want = 500
	var seedCounter uint64
	refsList := make([]StateClusterRefs, 0, want)
	seenChild := make(map[uint64]struct{}, want)
	seenCamp := make(map[uint64]struct{}, want)
	usedParent := make(map[uint64]struct{}, want)
	campLoad := make(map[uint64]int, want)
	for len(refsList) < want {
		var chosenObs StateObservation
		var chosenChildSet, chosenCampSet, chosenCampShard uint64
		have := false
		for tries := 0; tries < 200000 && !have; tries++ {
			seedCounter++
			v := vecFor(seedCounter)
			flags := flagsFor(seedCounter)
			env := StateEnvelope{
				RecordID:      seedCounter*10 + 1,
				TimestampNs:   t0 + int64(seedCounter)*int64(time.Millisecond),
				SessionHash:   0xabc000 + seedCounter,
				ExactRouteKey: 0x1234,
				FieldAndValID: seedCounter + 1,
				FlagsMeta:     svecPackFlagsMeta(flags, 0, 200, 12),
			}
			probeObs := stateTestObs(v, env)
			dv := probeObs.Vec.Dequantize()
			posture := svecPostureSoftLSH(&dv, flags)
			if flags&StateFlagMayResolveBenign != 0 {
				posture &^= 3
			}
			campAnchor, _ := campAnchorFor(dv, flags)
			campShard := campAnchor & stateShardMask
			_, campSet := unpackClusterLocatorKey(campAnchor, sc.campShards[campShard].setMask)
			if campSet < 1024 {
				continue
			}
			campBin := (campShard << 32) | campSet
			if campLoad[campBin] >= 6 {
				continue
			}
			for ptries := uint64(1); ptries <= 20000; ptries++ {
				parentCand := svecMix64(seedCounter*0x9e3779b97f4a7c15 ^ ptries*0xbf58476d1ce4e5b9)
				if parentCand == 0 {
					parentCand = 1
				}
				if _, used := usedParent[parentCand]; used {
					continue
				}
				parentHash := svecMix64(parentCand)
				childSet := (parentHash >> stateShardBits) & sc.routeShards[0].childSetMask
				if childSet < 1024 {
					continue
				}
				exactChildKey := svecMix64(parentCand ^ ((uint64(dv.EndpointSoftLSH()) << 16) |
					(uint64(dv.FocusSoftLSH()) << 8) | uint64(posture)))
				if exactChildKey&(0x1F<<16) != (0x1F << 16) {
					continue
				}
				usedParent[parentCand] = struct{}{}
				probeObs.Envelope.ExactRouteKey = parentCand
				chosenObs = probeObs
				chosenChildSet = childSet
				chosenCampSet = campSet
				chosenCampShard = campShard
				have = true
				break
			}
		}
		if !have {
			t.Fatal("failed to find large-capacity locator observation candidate")
		}
		assess := sc.ObserveLive(chosenObs)
		refs := assess.Refs
		if refs.RouteKey == 0 || refs.CampaignKey == 0 {
			t.Fatalf("zero referenced key at count=%d: %+v", len(refsList), refs)
		}
		gotShard, gotSet := unpackClusterLocatorKey(refs.RouteKey, sc.routeShards[0].childSetMask)
		wantShard := svecMix64(chosenObs.Envelope.ExactRouteKey) & stateShardMask
		if gotShard != wantShard || gotSet != chosenChildSet || gotSet < 1024 {
			t.Fatalf("route locator mismatch: got shard=%d set=%d want shard=%d set=%d key=%x",
				gotShard, gotSet, wantShard, chosenChildSet, refs.RouteKey)
		}
		gotCShard, gotCSet := unpackClusterLocatorKey(refs.CampaignKey, sc.campShards[0].setMask)
		if gotCShard != chosenCampShard || gotCSet != chosenCampSet || gotCSet < 1024 {
			t.Fatalf("campaign locator mismatch: got shard=%d set=%d want shard=%d set=%d key=%x",
				gotCShard, gotCSet, chosenCampShard, chosenCampSet, refs.CampaignKey)
		}
		if _, dup := seenChild[refs.RouteKey]; dup {
			continue
		}
		if _, dup := seenCamp[refs.CampaignKey]; dup {
			continue
		}
		seenChild[refs.RouteKey] = struct{}{}
		seenCamp[refs.CampaignKey] = struct{}{}
		campLoad[(chosenCampShard<<32)|chosenCampSet]++
		refsList = append(refsList, refs)
	}
	for i, refs := range refsList {
		rs, ok := sc.InspectCluster(ClusterViewRouteShape, refs.RouteKey)
		if !ok || rs.View != ClusterViewRouteShape || rs.Key != refs.RouteKey {
			t.Fatalf("route InspectCluster miss %d/%d key=%x ok=%v", i+1, want, refs.RouteKey, ok)
		}
		cs, ok := sc.InspectCluster(ClusterViewCampaign, refs.CampaignKey)
		if !ok || cs.View != ClusterViewCampaign || cs.Key != refs.CampaignKey {
			t.Fatalf("campaign InspectCluster miss %d/%d key=%x ok=%v", i+1, want, refs.CampaignKey, ok)
		}
	}

	// Also exercise the low-set<1024 + preserved bit16 collision edge for both views.
	const extra = 16
	for done := 0; done < extra; {
		var chosenObs StateObservation
		var chosenChildSet, chosenCampSet, chosenCampShard uint64
		have := false
		for tries := 0; tries < 100000 && !have; tries++ {
			seedCounter++
			v := vecFor(seedCounter)
			flags := flagsFor(seedCounter)
			env := StateEnvelope{
				RecordID:      seedCounter*10 + 2,
				TimestampNs:   t0 + int64(seedCounter)*int64(time.Millisecond),
				SessionHash:   0xdef000 + seedCounter,
				ExactRouteKey: 0x4321,
				FieldAndValID: seedCounter + 1,
				FlagsMeta:     svecPackFlagsMeta(flags, 0, 200, 12),
			}
			probeObs := stateTestObs(v, env)
			dv := probeObs.Vec.Dequantize()
			posture := svecPostureSoftLSH(&dv, flags)
			if flags&StateFlagMayResolveBenign != 0 {
				posture &^= 3
			}
			maxCue := dv[DimSVecCueSQLi]
			topCue := 0
			for i := 1; i < 8; i++ {
				c := dv[DimSVecCueSQLi+i]
				if c > maxCue {
					maxCue = c
					topCue = i
				}
			}
			if maxCue < cfg.CampaignMinCue {
				topCue = 8
			}
			exactCampKey := svecMix64((uint64(probeObs.Vec.ClientSoftLSH()) << 16) |
				(uint64(probeObs.Vec.FocusSoftLSH()) << 8) | uint64(topCue))
			if exactCampKey&(1<<16) == 0 {
				continue
			}
			campAnchor, _ := campAnchorFor(dv, flags)
			campShard := campAnchor & stateShardMask
			_, campSet := unpackClusterLocatorKey(campAnchor, sc.campShards[campShard].setMask)
			if campSet >= 1024 {
				continue
			}
			for ptries := uint64(1); ptries <= 20000; ptries++ {
				parentCand := svecMix64(seedCounter*0x94d049bb133111eb ^ ptries*0xbf58476d1ce4e5b9)
				if parentCand == 0 {
					parentCand = 1
				}
				parentHash := svecMix64(parentCand)
				childSet := (parentHash >> stateShardBits) & sc.routeShards[0].childSetMask
				if childSet >= 1024 {
					continue
				}
				exactChildKey := svecMix64(parentCand ^ ((uint64(dv.EndpointSoftLSH()) << 16) |
					(uint64(dv.FocusSoftLSH()) << 8) | uint64(posture)))
				if exactChildKey&(1<<16) == 0 {
					continue
				}
				probeObs.Envelope.ExactRouteKey = parentCand
				chosenObs = probeObs
				chosenChildSet = childSet
				chosenCampSet = campSet
				chosenCampShard = campShard
				have = true
				break
			}
		}
		if !have {
			t.Fatal("failed to find low-set bit16 collision candidate")
		}
		refs := sc.ObserveLive(chosenObs).Refs
		gotShard, gotSet := unpackClusterLocatorKey(refs.RouteKey, sc.routeShards[0].childSetMask)
		wantShard := svecMix64(chosenObs.Envelope.ExactRouteKey) & stateShardMask
		if gotShard != wantShard || gotSet != chosenChildSet || gotSet >= 1024 {
			t.Fatalf("edge route locator mismatch: got shard=%d set=%d want shard=%d set=%d",
				gotShard, gotSet, wantShard, chosenChildSet)
		}
		gotCShard, gotCSet := unpackClusterLocatorKey(refs.CampaignKey, sc.campShards[0].setMask)
		if gotCShard != chosenCampShard || gotCSet != chosenCampSet || gotCSet >= 1024 {
			t.Fatalf("edge campaign locator mismatch: got shard=%d set=%d want shard=%d set=%d",
				gotCShard, gotCSet, chosenCampShard, chosenCampSet)
		}
		if _, ok := sc.InspectCluster(ClusterViewRouteShape, refs.RouteKey); !ok {
			t.Fatalf("edge route InspectCluster miss key=%x", refs.RouteKey)
		}
		if _, ok := sc.InspectCluster(ClusterViewCampaign, refs.CampaignKey); !ok {
			t.Fatalf("edge campaign InspectCluster miss key=%x", refs.CampaignKey)
		}
		done++
	}
}

func TestStateClusterCustomMergeAndSignalPolicy(t *testing.T) {
	// Zero-valued policy fields fall back to documented defaults.
	zeroSc := NewStateClusterer(StateClusterConfig{ActorSlots: 8192})
	gotCfg := zeroSc.Config()
	if gotCfg.MergePolicy != DefaultStateMergePolicy() {
		t.Fatalf("zero-valued MergePolicy not defaulted: %+v", gotCfg.MergePolicy)
	}
	if gotCfg.SignalPolicy != DefaultStateSignalPolicy() {
		t.Fatalf("zero-valued SignalPolicy not defaulted: %+v", gotCfg.SignalPolicy)
	}

	// Merge sensitivity: identical merge-visible subspaces but different
	// FocusSoftLSH child keys. Default policy merges; stricter policy splits.
	makeRouteObs := func(sess uint64, flip bool, rec uint64) StateObservation {
		var v SVec
		v[DimSVecAuthPresence] = .70
		v[DimSVecActionMutability] = .20
		v[DimSVecResourceGranularity] = .80
		v[DimSVecFocusScalarPurity] = .70
		v[DimSVecFocusRhythmSketch0] = .60
		if flip {
			v[DimSVecFocusRhythmSketch0] = -.60
		}
		env := StateEnvelope{
			RecordID:      rec,
			TimestampNs:   int64(rec) * int64(time.Second),
			SessionHash:   sess,
			ExactRouteKey: 0x5151,
			FieldAndValID: rec,
			FlagsMeta:     svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 12),
		}
		return stateTestObs(v, env)
	}
	countRouteChildren := func(sc *StateClusterer) (clusters int, total uint32) {
		for _, s := range sc.Snapshot(1) {
			if s.View == ClusterViewRouteShape {
				clusters++
				total += s.Count
			}
		}
		return clusters, total
	}
	obsA := makeRouteObs(0x101, false, 1)
	obsB := makeRouteObs(0x202, true, 2)
	scDefault := NewStateClusterer(DefaultStateClusterConfig())
	scDefault.Observe(obsA)
	scDefault.Observe(obsB)
	if clusters, total := countRouteChildren(scDefault); clusters != 1 || total != 2 {
		t.Fatalf("default merge policy route children = %d clusters total=%d, want 1/2", clusters, total)
	}
	customMergeCfg := DefaultStateClusterConfig()
	customMergeCfg.MergePolicy.RouteChildMinCosine = 1.01
	scCustomMerge := NewStateClusterer(customMergeCfg)
	if scCustomMerge.Config().MergePolicy.RouteChildMinCosine != 1.01 {
		t.Fatalf("custom RouteChildMinCosine not preserved: %g", scCustomMerge.Config().MergePolicy.RouteChildMinCosine)
	}
	scCustomMerge.Observe(obsA)
	scCustomMerge.Observe(obsB)
	if clusters, total := countRouteChildren(scCustomMerge); clusters != 2 || total != 2 {
		t.Fatalf("strict merge policy route children = %d clusters total=%d, want 2/2", clusters, total)
	}

	// Signal sensitivity: blind-probe oscillation fires under default policy
	// but is suppressed when SubThresholdMinObs is raised.
	values := []string{"id", "id'", "id''", "id' AND 1=1", "id' AND 1=2", "id'", "id''", "id'"}
	salt := stateTestSalt()
	baseNs := int64(1_700_000_000_000_000_000)
	obsList := make([]StateObservation, 0, len(values))
	for i, raw := range values {
		meta := ObserveMeta{
			RecordID:    uint64(i + 1),
			TimestampNs: baseNs + int64(i+1)*int64(time.Second),
			TenantSalt:  salt,
		}
		_, obs := EmbedPayloadSVec([]byte(raw), meta)
		obs.Envelope.SessionHash = 0xabcdef12345
		obs.Envelope.ExactRouteKey = 0x600d
		obs.Envelope.FlagsMeta = svecPackFlagsMeta(StateFlagMayResolveBenign, 0, 200, 10)
		obsList = append(obsList, obs)
	}
	defaultSigSc := NewStateClusterer(DefaultStateClusterConfig())
	var defaultFired bool
	for _, obs := range obsList {
		if a := defaultSigSc.ObserveLive(obs); a.Signals&StateSignalBlindProbe != 0 {
			defaultFired = true
		}
	}
	if !defaultFired {
		t.Fatal("default SignalPolicy did not fire StateSignalBlindProbe")
	}
	customSigCfg := DefaultStateClusterConfig()
	customSigCfg.SignalPolicy.SubThresholdMinObs = 100
	customSigSc := NewStateClusterer(customSigCfg)
	var customFired bool
	for _, obs := range obsList {
		if a := customSigSc.ObserveLive(obs); a.Signals&StateSignalBlindProbe != 0 {
			customFired = true
		}
	}
	if customFired {
		t.Fatal("custom SignalPolicy SubThresholdMinObs=100 still fired StateSignalBlindProbe")
	}

	// ToSessionInfo round-trips mean IAT and regularity using shared constants.
	var timingRegular welfordTiming
	start := int64(1_000_000_000)
	timingRegular.Add(start)
	for i := 1; i <= 10; i++ {
		timingRegular.Add(start + int64(i)*int64(time.Second))
	}
	sumRegular := StateClusterSummary{Count: 11}
	sumRegular.Features = svecBuildClusterVec(&sumRegular, timingRegular, 0, nil, false, 0, 0)
	siRegular := sumRegular.ToSessionInfo()
	if math.Abs(siRegular.DurationMs-10000) > 1e-2 {
		t.Fatalf("regular DurationMs = %g want 10000", siRegular.DurationMs)
	}
	if len(siRegular.RequestIATMs) != 10 {
		t.Fatalf("regular RequestIATMs len=%d want 10", len(siRegular.RequestIATMs))
	}
	for i, iat := range siRegular.RequestIATMs {
		if math.Abs(iat-1000) > 1e-2 {
			t.Fatalf("regular IAT[%d] = %g want 1000", i, iat)
		}
	}

	var timingAlt welfordTiming
	ts := start
	timingAlt.Add(ts)
	for i := 0; i < 10; i++ {
		if i%2 == 0 {
			ts += int64(800 * time.Millisecond)
		} else {
			ts += int64(1200 * time.Millisecond)
		}
		timingAlt.Add(ts)
	}
	sumAlt := StateClusterSummary{Count: 11}
	sumAlt.Features = svecBuildClusterVec(&sumAlt, timingAlt, 0, nil, false, 0, 0)
	siAlt := sumAlt.ToSessionInfo()
	meanWant := float64(timingAlt.MeanMs())
	reg := float64(timingAlt.Regularity())
	if reg <= 0 || reg >= 1 {
		t.Fatalf("alternating timing regularity = %g want in (0,1)", reg)
	}
	cvWant := (1 - reg) / clusterIATCVFactor
	if math.Abs(siAlt.DurationMs-meanWant*10) > 1e-2 {
		t.Fatalf("alternating DurationMs = %g want %g", siAlt.DurationMs, meanWant*10)
	}
	for i, iat := range siAlt.RequestIATMs {
		want := meanWant * (1 + cvWant)
		if i%2 == 1 {
			want = meanWant * (1 - cvWant)
		}
		if math.Abs(iat-want) > 1e-2 {
			t.Fatalf("alternating IAT[%d] = %g want %g", i, iat, want)
		}
	}
}
