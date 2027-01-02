// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import "math/bits"

// RawResolverFunc optionally inspects external raw request records (via
// summary.MedoidRecordIDs) for rare gray-zone clusters in EscalateReview.
// Returning StateActionNone keeps the current assessment unchanged.
type RawResolverFunc func(view ClusterViewKind, summary StateClusterSummary) StateLiveAction

// slotModelCache stores the last evaluated model verdict on a cluster slot so
// non-milestone observations serve the decision in O(1) with zero allocations.
type slotModelCache struct {
	evalCount   uint32
	cachedPeakQ uint8
	cachedFlags uint8
	action      StateLiveAction
	family      StateThreatFamily
	signals     StateAnomalyFlags
}

type statePendingRawResolver struct {
	view      ClusterViewKind
	key       uint64
	fam       StateThreatFamily
	sig       StateAnomalyFlags
	mayBenign bool
}

func quantizeUnitByte(x float32) uint8 {
	if !(x > 0) {
		return 0
	}
	if x >= 1 {
		return 255
	}
	return uint8(x*255 + 0.5)
}

func stateSlotFlagsDigest(slot *clusterSlot, mayResolveBenign bool) uint8 {
	if slot == nil {
		return 0
	}
	var d uint8
	if mayResolveBenign {
		d |= 1 << 0
	}
	if slot.hardBlockBenign {
		d |= 1 << 1
	}
	if slot.alertCount > 0 {
		d |= 1 << 2
	}
	if slot.authFailCount > 0 {
		d |= 1 << 3
	}
	if slot.status4xxCount >= 4 {
		d |= 1 << 4
	}
	if slot.status5xxCount > 0 {
		d |= 1 << 5
	}
	if slot.monotonicSteps >= 3 {
		d |= 1 << 6
	}
	if slot.incompleteCount > 0 {
		d |= 1 << 7
	}
	return d
}

// shouldWakeStateModel gates inline model inference to dyadic/half-dyadic
// milestones, break-glass peak flame jumps, and key state flag transitions.
// Singletons are never scored here; Pass-1 stateless detection handles them.
func shouldWakeStateModel(slot *clusterSlot, view ClusterViewKind, maxPeak float32, flagsDigest uint8, mayResolveBenign bool) bool {
	_ = view
	if slot == nil || slot.count < 2 {
		return false
	}
	cache := &slot.modelCache
	if cache.evalCount == 0 {
		return true
	}
	if slot.count&63 == 0 || bits.Len32(slot.count)-bits.TrailingZeros32(slot.count) <= 2 {
		return true
	}
	if int(quantizeUnitByte(maxPeak)) > int(cache.cachedPeakQ)+5 {
		return true
	}
	if flagsDigest&^cache.cachedFlags != 0 {
		return true
	}
	if mayResolveBenign && cache.cachedFlags&(1<<0) == 0 {
		return true
	}
	return false
}

func trackSlotWakeOnly(view ClusterViewKind, slot *clusterSlot, mayResolveBenign bool) bool {
	if slot == nil || slot.count < 2 {
		return false
	}
	maxPeak := slotMaxCuePeak(slot)
	digest := stateSlotFlagsDigest(slot, mayResolveBenign)
	if !shouldWakeStateModel(slot, view, maxPeak, digest, mayResolveBenign) {
		return false
	}
	c := &slot.modelCache
	if c.evalCount != ^uint32(0) {
		c.evalCount++
	}
	c.cachedPeakQ = quantizeUnitByte(maxPeak)
	c.cachedFlags = digest
	return true
}

func stateSignalThreatFamily(sig StateAnomalyFlags) StateThreatFamily {
	switch {
	case sig&StateSignalBlindProbe != 0:
		return StateThreatBlindProbe
	case sig&StateSignalSequentialIDOR != 0:
		return StateThreatSequentialIDOR
	case sig&StateSignalCredentialStuffing != 0:
		return StateThreatCredentialStuffing
	case sig&StateSignalReconScan != 0:
		return StateThreatReconScan
	case sig&StateSignalDistributedCampaign != 0:
		return StateThreatDistributedCampaign
	case sig&StateSignalAutomatedCadence != 0:
		return StateThreatAutomatedCadence
	case sig&StateSignalRareRouteOutlier != 0:
		return StateThreatRareOutlierDiluted
	default:
		return StateThreatNone
	}
}

func (sc *StateClusterer) buildSlotClusterVecInto(dst *ClusterVec, view ClusterViewKind, slot *clusterSlot, parent *clusterSlot) {
	if dst == nil {
		return
	}
	*dst = ClusterVec{}
	if slot == nil {
		return
	}
	// Share the exact summary feature construction used by Snapshot so live
	// inference and training rows have zero feature drift.
	sum := sc.summarizeSlot(view, slot, parent)
	*dst = sum.Features
}

func (sc *StateClusterer) evaluateSlotModel(view ClusterViewKind, slot *clusterSlot, parent *clusterSlot, mayResolveBenign bool) (StateModelPrediction, bool) {
	if sc == nil || sc.model == nil || slot == nil || slot.count < 2 {
		return StateModelPrediction{}, false
	}
	maxPeak := slotMaxCuePeak(slot)
	digest := stateSlotFlagsDigest(slot, mayResolveBenign)
	if !shouldWakeStateModel(slot, view, maxPeak, digest, mayResolveBenign) {
		c := &slot.modelCache
		return StateModelPrediction{
			Action:    c.action,
			TopFamily: c.family,
			Signals:   c.signals,
		}, false
	}
	var cvec ClusterVec
	sc.buildSlotClusterVecInto(&cvec, view, slot, parent)
	pred := sc.model.Predict(&cvec, view, mayResolveBenign)
	c := &slot.modelCache
	if c.evalCount != ^uint32(0) {
		c.evalCount++
	}
	c.cachedPeakQ = quantizeUnitByte(maxPeak)
	c.cachedFlags = digest
	c.action = pred.Action
	c.family = pred.TopFamily
	c.signals = pred.Signals
	return pred, true
}

func applyStateModelPrediction(assess *StateLiveAssessment, view ClusterViewKind, slot *clusterSlot, pred StateModelPrediction, sp *StateSignalPolicy) {
	if assess == nil || slot == nil {
		return
	}
	switch pred.Action {
	case StateActionEscalateBlock, StateActionEscalateReview:
		if slot.alertCount == 0 && sp != nil && sp.SubThresholdMinObs > defaultSubThresholdMinObs && slot.count < sp.SubThresholdMinObs {
			sig := pred.Signals &^ StateSignalBlindProbe
			if pred.TopFamily == StateThreatBlindProbe && sig == 0 {
				return
			}
			pred.Signals = sig
			if pred.TopFamily == StateThreatBlindProbe {
				pred.TopFamily = stateSignalThreatFamily(sig)
			}
		}
		sig := pred.Signals
		fam := pred.TopFamily
		if fam == StateThreatNone {
			fam = stateSignalThreatFamily(sig)
		}
		if sig == 0 && fam != StateThreatNone {
			sig = fam.SignalFlag()
		}
		if sig == 0 {
			sig = StateSignalRareRouteOutlier
			fam = StateThreatRareOutlierDiluted
		}
		assess.addSignalWithFamily(sig, pred.Action, view, slot.key, fam)
	}
}

func applyResolvedStateAction(assess *StateLiveAssessment, view ClusterViewKind, key uint64, fam StateThreatFamily, sig StateAnomalyFlags, resolved StateLiveAction, mayResolveBenign bool) bool {
	if assess == nil {
		return false
	}
	if resolved == StateActionEscalateBlock {
		if fam == StateThreatNone {
			fam = stateSignalThreatFamily(sig)
		}
		if sig == 0 && fam != StateThreatNone {
			sig = fam.SignalFlag()
		}
		if sig == 0 {
			sig = StateSignalRareRouteOutlier
			fam = StateThreatRareOutlierDiluted
		}
		assess.addSignalWithFamily(sig, StateActionEscalateBlock, view, key, fam)
		return false
	}
	if resolved == StateActionAutoResolveBenign && mayResolveBenign && view == ClusterViewRouteShape {
		return true
	}
	// None/Review/unsafe AutoResolve keep the original EscalateReview verdict.
	if fam == StateThreatNone {
		fam = stateSignalThreatFamily(sig)
	}
	if sig == 0 && fam != StateThreatNone {
		sig = fam.SignalFlag()
	}
	if sig == 0 {
		sig = StateSignalRareRouteOutlier
		fam = StateThreatRareOutlierDiluted
	}
	assess.addSignalWithFamily(sig, StateActionEscalateReview, view, key, fam)
	return false
}
