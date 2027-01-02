// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"testing"
	"time"
)

// TestStateDecayRouteMayResolveBenignSurvivesHalfLives verifies that a
// multi-author benign route keeps MayResolveBenign after its decayed count
// drops below MinBenignActors, because the HLL actor cardinality is lifetime
// scoped and clamped against max(count, totalObs).
func TestStateDecayRouteMayResolveBenignSurvivesHalfLives(t *testing.T) {
	cfg := DefaultStateClusterConfig()
	cfg.HalfLife = 2 * time.Minute
	cfg.IdleExpire = 10 * time.Minute
	cfg.DisableDecay = false
	cfg.DisableDefaultModel = true
	sc := NewStateClusterer(cfg)

	var v SVec
	v[DimSVecAuthPresence] = .6
	v[DimSVecActionMutability] = .2
	v[DimSVecResourceGranularity] = .85
	v[DimSVecFocusScalarPurity] = .9

	baseNs := int64(1_700_000_000_000_000_000)
	const route = uint64(0x88889999aaaabbbb)
	flags := svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 10)

	var last StateLiveAssessment
	rec := uint64(1)
	for i := 0; i < 8; i++ {
		author := uint64(0x100 + i%4)
		env := StateEnvelope{
			RecordID:      rec,
			TimestampNs:   baseNs + int64(i)*int64(time.Second),
			SessionHash:   author,
			ExactRouteKey: route,
			FieldAndValID: uint64(1000 + i),
			FlagsMeta:     flags,
		}
		last = sc.ObserveLive(stateTestObs(v, env))
		rec++
	}
	if !last.RouteMayResolveBenign {
		t.Fatalf("route not benign-resolvable after 8 packets from 4 authors: %+v", last)
	}
	routeKey := last.Refs.RouteKey
	before, ok := sc.InspectCluster(ClusterViewRouteShape, routeKey)
	if !ok || before.Count != 8 || before.UniqueActors < 3 {
		t.Fatalf("pre-decay route summary = %+v ok=%v, want count=8 uniqueActors>=3", before, ok)
	}

	// Pause 2.5 half-lives (< IdleExpire) so count decays to 1 before update.
	later := baseNs + int64(5*time.Minute)
	env := StateEnvelope{
		RecordID:      rec,
		TimestampNs:   later,
		SessionHash:   0x100,
		ExactRouteKey: route,
		FieldAndValID: uint64(2000),
		FlagsMeta:     flags,
	}
	after := sc.ObserveLive(stateTestObs(v, env))
	if after.Refs.RouteCount > 2 {
		t.Fatalf("decayed route count=%d, want <=2 after 2.5 half-lives", after.Refs.RouteCount)
	}
	if !after.RouteMayResolveBenign {
		t.Fatalf("RouteMayResolveBenign revoked after decay: count=%d summary=%+v", after.Refs.RouteCount, after)
	}
}

// TestStateDecayInvalidatesModelCacheAndAlertFloor verifies that lazy decay
// preserves a non-zero alertCount floor and resets modelCache so the next
// non-milestone packet re-evaluates the decayed cluster vector.
func TestStateDecayInvalidatesModelCacheAndAlertFloor(t *testing.T) {
	baseNs := int64(1_700_000_000_000_000_000)

	t.Run("alert floor", func(t *testing.T) {
		cfg := DefaultStateClusterConfig()
		cfg.HalfLife = 2 * time.Minute
		cfg.IdleExpire = 10 * time.Minute
		cfg.DisableDecay = false
		cfg.DisableDefaultModel = true
		sc := NewStateClusterer(cfg)

		var v SVec
		v[DimSVecAuthPresence] = .6
		v[DimSVecActionMutability] = .2
		v[DimSVecResourceGranularity] = .85
		v[DimSVecFocusScalarPurity] = .9

		const session = uint64(0xabc)
		const route = uint64(0x1234)
		first := StateEnvelope{
			RecordID:      1,
			TimestampNs:   baseNs,
			SessionHash:   session,
			ExactRouteKey: route,
			FieldAndValID: 1,
			FlagsMeta:     svecPackFlagsMeta(StateFlagAlert|StateFlagReview, 0, 200, 10),
		}
		if a := sc.ObserveLive(stateTestObs(v, first)); a.Refs.ActorCount != 1 {
			t.Fatalf("first actor count=%d want 1", a.Refs.ActorCount)
		}

		second := StateEnvelope{
			RecordID:      2,
			TimestampNs:   baseNs + int64(5*time.Minute), // 2.5 half-lives
			SessionHash:   session,
			ExactRouteKey: route,
			FieldAndValID: 2,
			FlagsMeta:     svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 10),
		}
		if a := sc.ObserveLive(stateTestObs(v, second)); a.Refs.ActorCount != 2 {
			t.Fatalf("second actor count=%d want 2 after decayed 1 + 1", a.Refs.ActorCount)
		}

		actorKey := svecMix64(0x9f66418aa8df5e4e ^ session)
		sum, ok := sc.InspectCluster(ClusterViewActor, actorKey)
		if !ok {
			t.Fatal("actor cluster missing after decay")
		}
		if sum.AlertCount < 1 {
			t.Fatalf("AlertCount=%d want >=1 after 2.5 half-lives", sum.AlertCount)
		}
		if sum.Features[DimClusterAlertRatio] <= 0 {
			t.Fatalf("DimClusterAlertRatio=%v want >0", sum.Features[DimClusterAlertRatio])
		}
	})

	t.Run("model cache reset", func(t *testing.T) {
		cfg := DefaultStateClusterConfig()
		cfg.HalfLife = 2 * time.Minute
		cfg.IdleExpire = 10 * time.Minute
		cfg.DisableDecay = false
		sc := NewStateClusterer(cfg)

		var v SVec
		v[DimSVecAuthPresence] = .7
		v[DimSVecActionMutability] = .2
		v[DimSVecFocusScalarPurity] = .9
		v[DimSVecCueSQLi] = .10

		const session = uint64(0xbeef)
		const route = uint64(0x4321)
		flags := svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 12)
		for i := 1; i <= 8; i++ {
			env := StateEnvelope{
				RecordID:      uint64(i),
				TimestampNs:   baseNs + int64(i)*int64(time.Second),
				SessionHash:   session,
				ExactRouteKey: route,
				FieldAndValID: uint64(100 + i),
				FlagsMeta:     flags,
			}
			a := sc.ObserveLive(stateTestObs(v, env))
			if a.Refs.ActorCount != uint32(i) {
				t.Fatalf("packet %d actor count=%d want %d", i, a.Refs.ActorCount, i)
			}
		}

		// Exactly one half-life after packet 8: count 8 decays to 4 and the
		// next packet lands on non-milestone count=5.
		env := StateEnvelope{
			RecordID:      9,
			TimestampNs:   baseNs + 8*int64(time.Second) + int64(2*time.Minute),
			SessionHash:   session,
			ExactRouteKey: route,
			FieldAndValID: 109,
			FlagsMeta:     flags,
		}
		a := sc.ObserveLive(stateTestObs(v, env))
		if a.Refs.ActorCount != 5 {
			t.Fatalf("post-decay actor count=%d want 5", a.Refs.ActorCount)
		}
		if !a.ModelEvaluated || a.WakeMask == 0 {
			t.Fatalf("post-decay non-milestone count=5 did not wake model: evaluated=%v mask=%#x",
				a.ModelEvaluated, a.WakeMask)
		}
	})
}

// TestStateTrackWakeWithoutModelParity verifies that TrackWakeWithoutModel
// reproduces live evaluateSlotModel WakeMask bit-for-bit across dyadic
// milestones, a +5 peak break-glass jump, a flagsDigest transition, the
// periodic count=64 wakeup, and a post-decay cache-reset wakeup.
func TestStateTrackWakeWithoutModelParity(t *testing.T) {
	baseCfg := DefaultStateClusterConfig()
	baseCfg.HalfLife = 2 * time.Minute
	baseCfg.IdleExpire = 10 * time.Minute
	baseCfg.DisableDecay = false

	scLive := NewStateClusterer(baseCfg)
	if scLive.model == nil {
		t.Fatal("live clusterer did not bind default model")
	}
	trackCfg := baseCfg
	trackCfg.DisableDefaultModel = true
	trackCfg.TrackWakeWithoutModel = true
	scTrack := NewStateClusterer(trackCfg)
	if scTrack.model != nil {
		t.Fatal("track clusterer unexpectedly bound a model")
	}

	var vBase SVec
	vBase[DimSVecAuthPresence] = .7
	vBase[DimSVecActionMutability] = .2
	vBase[DimSVecFocusScalarPurity] = .9
	vBase[DimSVecCueSQLi] = .10
	vJump := vBase
	vJump[DimSVecCueSQLi] = .45

	baseNs := int64(1_700_000_000_000_000_000)
	const session = uint64(0x777788889999aaaa)
	const route = uint64(0x5151515151515151)
	baseFlags := svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign, 0, 200, 12)
	changedFlags := svecPackFlagsMeta(StateFlagReview|StateFlagMayResolveBenign|StateFlagIncomplete, 0, 200, 12)

	for i := 1; i <= 65; i++ {
		v := vBase
		if i >= 5 {
			v = vJump
		}
		flags := baseFlags
		if i >= 7 {
			flags = changedFlags
		}
		ts := baseNs + int64(i)*int64(time.Second)
		if i == 65 {
			// One half-life after packet 64 (base+64s).
			ts = baseNs + 64*int64(time.Second) + int64(2*time.Minute)
		}
		obs := stateTestObs(v, StateEnvelope{
			RecordID:      uint64(i),
			TimestampNs:   ts,
			SessionHash:   session,
			ExactRouteKey: route,
			FieldAndValID: uint64(1000 + i),
			FlagsMeta:     flags,
		})
		aLive := scLive.ObserveLive(obs)
		aTrack := scTrack.ObserveLive(obs)
		if aLive.WakeMask != aTrack.WakeMask {
			t.Fatalf("packet %d WakeMask live=%#x track=%#x", i, aLive.WakeMask, aTrack.WakeMask)
		}
		if (aLive.WakeMask != 0) != aLive.ModelEvaluated {
			t.Fatalf("packet %d WakeMask=%#x ModelEvaluated=%v", i, aLive.WakeMask, aLive.ModelEvaluated)
		}
		if aTrack.ModelEvaluated {
			t.Fatalf("packet %d TrackWakeWithoutModel set ModelEvaluated", i)
		}
		switch i {
		case 1:
			if aLive.WakeMask != 0 {
				t.Fatalf("packet 1 unexpectedly woke: %#x", aLive.WakeMask)
			}
		case 5, 7, 64, 65:
			if !aLive.WokeView(ClusterViewActor) {
				t.Fatalf("packet %d actor view did not wake: mask=%#x count=%d",
					i, aLive.WakeMask, aLive.Refs.ActorCount)
			}
		}
		if i == 65 && aLive.Refs.ActorCount != 33 {
			t.Fatalf("packet 65 post-decay actor count=%d want 33", aLive.Refs.ActorCount)
		}
	}
}

// TestAddSignalWithFamilyDistributedCampaignSpecificityTieBreak verifies that
// an equal-severity DistributedCampaign signal evaluated after a RouteShape
// BlindProbe signal wins threat-family tie-breaking and updates the trigger.
func TestAddSignalWithFamilyDistributedCampaignSpecificityTieBreak(t *testing.T) {
	var a StateLiveAssessment
	a.addSignalWithFamily(StateSignalBlindProbe, StateActionEscalateBlock, ClusterViewRouteShape, 0x1111, StateThreatBlindProbe)
	a.addSignalWithFamily(StateSignalDistributedCampaign, StateActionEscalateBlock, ClusterViewCampaign, 0x2222, StateThreatDistributedCampaign)

	if a.Action != StateActionEscalateBlock {
		t.Fatalf("Action=%v want %v", a.Action, StateActionEscalateBlock)
	}
	if a.ThreatFamily != StateThreatDistributedCampaign {
		t.Fatalf("ThreatFamily=%v want %v", a.ThreatFamily, StateThreatDistributedCampaign)
	}
	if a.TriggerView != ClusterViewCampaign {
		t.Fatalf("TriggerView=%v want %v", a.TriggerView, ClusterViewCampaign)
	}
	if a.TriggerKey != 0x2222 {
		t.Fatalf("TriggerKey=%#x want 0x2222", a.TriggerKey)
	}
	if want := StateSignalBlindProbe | StateSignalDistributedCampaign; a.Signals != want {
		t.Fatalf("Signals=%#x want %#x", a.Signals, want)
	}
}
