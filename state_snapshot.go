// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import "math"

func routeParentKeyFromObs(v *SVec, env *StateEnvelope) uint64 {
	if env.ExactRouteKey != 0 {
		return env.ExactRouteKey
	}
	return uint64(v.EndpointSoftLSH()) | (1 << 63)
}

// StateClusterSummary is a detached snapshot of one active cluster.
type StateClusterSummary struct {
	View                ClusterViewKind
	Key                 uint64
	ParentRouteKey      uint64
	Count               uint32
	TotalCount          uint32
	UniqueActors        uint32
	UniqueRoutes        uint32
	UniqueTargets       uint32
	UniqueFocusVals     uint32
	MaxSessionsOnIP     uint32
	IntIDMonotonicRatio float32
	AlertCount          uint32
	ReviewCount         uint32
	AuthFailCount       uint32
	Status4xxCount      uint32
	Status5xxCount      uint32
	PostCount           uint32
	IncompleteCount     uint32
	MayResolveBenign    bool
	MedoidRecordIDs     [3]uint64
	Centroid            SVec
	Std                 SVec
	Peak                SVec
	Features            ClusterVec
}

func (sc *StateClusterer) summarizeSlot(view ClusterViewKind, slot *clusterSlot, parent *clusterSlot) StateClusterSummary {
	cent := slot.moments.CentroidSVec()
	std := slot.moments.StdSVec()
	peak := slot.moments.PeakSVec()
	totalCount := max(slot.count, slot.totalObs)
	uniqueActors := clampCardToCount(slot.uniqueActors.Count(), totalCount)
	mono := float32(0)
	if slot.intTransitions > 0 {
		mono = svecClamp01(float64(slot.monotonicSteps) / float64(slot.intTransitions))
	}
	benign := view == ClusterViewRouteShape && sc.slotMayResolveBenign(slot)
	s := StateClusterSummary{
		View:                view,
		Key:                 slot.key,
		ParentRouteKey:      slot.parentKey,
		Count:               slot.count,
		TotalCount:          totalCount,
		UniqueActors:        uniqueActors,
		UniqueRoutes:        clampCardToCount(slot.uniqueRoutes.Count(), totalCount),
		UniqueTargets:       clampCardToCount(slot.uniqueTargets.Count(), totalCount),
		UniqueFocusVals:     clampCardToCount(slot.uniqueFocusVals.Count(), totalCount),
		MaxSessionsOnIP:     slot.maxSessionsOnIP,
		IntIDMonotonicRatio: mono,
		AlertCount:          slot.alertCount,
		ReviewCount:         slot.reviewCount,
		AuthFailCount:       slot.authFailCount,
		Status4xxCount:      slot.status4xxCount,
		Status5xxCount:      slot.status5xxCount,
		PostCount:           slot.postCount,
		IncompleteCount:     slot.incompleteCount,
		MayResolveBenign:    benign,
		MedoidRecordIDs:     slot.reps,
		Centroid:            cent,
		Std:                 std,
		Peak:                peak,
	}
	var parentCent SVec
	hasParent := false
	var parentCount, parentActors uint32
	if view == ClusterViewRouteShape && slot.parentKey != 0 && parent != nil && parent.count > 0 {
		hasParent = true
		parentCent = parent.moments.CentroidSVec()
		parentCount = parent.count
		parentActors = clampCardToCount(parent.uniqueActors.Count(), max(parent.count, parent.totalObs))
	}
	s.Features = svecBuildClusterVec(&s, slot.timing, slot.encodingUnion, &parentCent, hasParent, parentCount, parentActors)
	return s
}

// SnapshotInto appends detached summaries for active non-expired clusters with
// count >= minCount. It reads active slots directly without post-hoc merging.
func (sc *StateClusterer) SnapshotInto(dst []StateClusterSummary, minCount uint32) []StateClusterSummary {
	dst = dst[:0]
	if sc == nil {
		return dst
	}
	sc.ensureInit()
	if minCount == 0 {
		minCount = 1
	}
	idleNs := int64(sc.cfg.IdleExpire)
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.actorShards[i]
		sh.mu.Lock()
		maxNs := sh.maxSeenNs
		for si := range sh.sets {
			set := &sh.sets[si]
			for w := 0; w < 4; w++ {
				s := &set[w]
				if s.count < minCount || slotExpiredAt(s, maxNs, idleNs) {
					continue
				}
				dst = append(dst, sc.summarizeSlot(ClusterViewActor, s, nil))
			}
		}
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.routeShards[i]
		sh.mu.Lock()
		maxNs := sh.maxSeenNs
		for si := range sh.children {
			set := &sh.children[si]
			for w := 0; w < 8; w++ {
				s := &set[w]
				if s.count < minCount || slotExpiredAt(s, maxNs, idleNs) {
					continue
				}
				parent := findParentSlotLocked(sh, s.parentKey, maxNs, idleNs)
				dst = append(dst, sc.summarizeSlot(ClusterViewRouteShape, s, parent))
			}
		}
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.campShards[i]
		sh.mu.Lock()
		maxNs := sh.maxSeenNs
		for si := range sh.sets {
			set := &sh.sets[si]
			for w := 0; w < 8; w++ {
				s := &set[w]
				if s.count < minCount || slotExpiredAt(s, maxNs, idleNs) {
					continue
				}
				dst = append(dst, sc.summarizeSlot(ClusterViewCampaign, s, nil))
			}
		}
		sh.mu.Unlock()
	}
	return dst
}

// ParentRouteSummary returns the aggregate parent-route baseline for a child
// cluster's ParentRouteKey in O(1) (4-way set lookup, no scan).
func (sc *StateClusterer) ParentRouteSummary(parentRouteKey uint64) (StateClusterSummary, bool) {
	if sc == nil || parentRouteKey == 0 {
		return StateClusterSummary{}, false
	}
	sc.ensureInit()
	ph := svecMix64(parentRouteKey)
	sh := &sc.routeShards[ph&stateShardMask]
	sh.mu.Lock()
	maxNs := sh.maxSeenNs
	idleNs := int64(sc.cfg.IdleExpire)
	var parent *clusterSlot
	pset := &sh.parents[(ph>>stateShardBits)&sh.parentSetMask]
	for w := 0; w < 4; w++ {
		p := &pset[w]
		if p.count > 0 && p.key == parentRouteKey {
			if !slotExpiredAt(p, maxNs, idleNs) {
				parent = p
			}
			break
		}
	}
	if parent == nil {
		sh.mu.Unlock()
		return StateClusterSummary{}, false
	}
	sum := sc.summarizeSlot(ClusterViewRouteShape, parent, nil)
	sh.mu.Unlock()
	return sum, true
}

// InspectCluster looks up one cluster by its referenced key. For default
// merge-on mode all three views are strictly O(1) single-set lookups via the
// dynamic-width locator stamped into route-child and campaign slot keys.
func (sc *StateClusterer) InspectCluster(view ClusterViewKind, key uint64) (StateClusterSummary, bool) {
	if sc == nil || key == 0 {
		return StateClusterSummary{}, false
	}
	sc.ensureInit()
	idleNs := int64(sc.cfg.IdleExpire)
	switch view {
	case ClusterViewActor:
		sh := &sc.actorShards[key&stateShardMask]
		sh.mu.Lock()
		maxNs := sh.maxSeenNs
		set := &sh.sets[(key>>stateShardBits)&sh.setMask]
		var slot *clusterSlot
		for w := 0; w < 4; w++ {
			s := &set[w]
			if s.count > 0 && s.key == key && !slotExpiredAt(s, maxNs, idleNs) {
				slot = s
				break
			}
		}
		if slot == nil {
			sh.mu.Unlock()
			return StateClusterSummary{}, false
		}
		sum := sc.summarizeSlot(ClusterViewActor, slot, nil)
		sh.mu.Unlock()
		return sum, true

	case ClusterViewRouteShape:
		if sc.cfg.DisableVectorMerge {
			for i := 0; i < stateShardCount; i++ {
				sh := &sc.routeShards[i]
				sh.mu.Lock()
				maxNs := sh.maxSeenNs
				var child *clusterSlot
				for si := range sh.children {
					set := &sh.children[si]
					for w := 0; w < 8; w++ {
						s := &set[w]
						if s.count > 0 && s.key == key {
							if !slotExpiredAt(s, maxNs, idleNs) {
								child = s
							}
							break
						}
					}
					if child != nil {
						break
					}
				}
				if child != nil {
					parent := findParentSlotLocked(sh, child.parentKey, maxNs, idleNs)
					sum := sc.summarizeSlot(ClusterViewRouteShape, child, parent)
					sh.mu.Unlock()
					return sum, true
				}
				sh.mu.Unlock()
			}
			return StateClusterSummary{}, false
		}
		shardIdx := key & stateShardMask
		sh := &sc.routeShards[shardIdx]
		sh.mu.Lock()
		maxNs := sh.maxSeenNs
		_, setIdx := unpackClusterLocatorKey(key, sh.childSetMask)
		set := &sh.children[setIdx]
		var child *clusterSlot
		for w := 0; w < 8; w++ {
			s := &set[w]
			if s.count > 0 && s.key == key && !slotExpiredAt(s, maxNs, idleNs) {
				child = s
				break
			}
		}
		if child == nil {
			sh.mu.Unlock()
			return StateClusterSummary{}, false
		}
		parent := findParentSlotLocked(sh, child.parentKey, maxNs, idleNs)
		sum := sc.summarizeSlot(ClusterViewRouteShape, child, parent)
		sh.mu.Unlock()
		return sum, true

	case ClusterViewCampaign:
		shardIdx := key & stateShardMask
		sh := &sc.campShards[shardIdx]
		sh.mu.Lock()
		maxNs := sh.maxSeenNs
		_, setIdx := unpackClusterLocatorKey(key, sh.setMask)
		set := &sh.sets[setIdx]
		var slot *clusterSlot
		for w := 0; w < 8; w++ {
			s := &set[w]
			if s.count > 0 && s.key == key && !slotExpiredAt(s, maxNs, idleNs) {
				slot = s
				break
			}
		}
		if slot == nil {
			sh.mu.Unlock()
			return StateClusterSummary{}, false
		}
		sum := sc.summarizeSlot(ClusterViewCampaign, slot, nil)
		sh.mu.Unlock()
		return sum, true
	}
	return StateClusterSummary{}, false
}

func (sc *StateClusterer) Snapshot(minCount uint32) []StateClusterSummary {
	return sc.SnapshotInto(nil, minCount)
}

// ToSessionInfo maps an actor cluster summary onto transport_wire.go's
// SessionInfo bridge for the built-in 256d wire model.
func (s StateClusterSummary) ToSessionInfo() SessionInfo {
	count := int(s.Count)
	if count < 0 {
		count = 0
	}
	sp := DefaultStateSignalPolicy()
	si := SessionInfo{ReqCount: count}
	si.UniquePathCount = int(s.UniqueRoutes)
	si.Status4xxCount = int(s.Status4xxCount)
	si.Status5xxCount = int(s.Status5xxCount)
	si.PostReqCount = int(s.PostCount)
	si.AuthFailStreak = int(s.AuthFailCount)
	if s.Status4xxCount == 0 && s.Status5xxCount == 0 && s.PostCount == 0 && s.AuthFailCount == 0 &&
		count >= int(sp.ErrorOracleMinObs) {
		if errAuth := s.Centroid[DimSVecRespErrorAuth]; errAuth > 0 {
			if errAuth >= sp.ErrorOracleMeanRespErr {
				errCount := int(math.Round(float64(count) * float64(errAuth)))
				if errCount > count {
					errCount = count
				}
				if errAuth >= sp.ErrorOracle5xxMean {
					si.Status5xxCount = errCount
				} else {
					si.Status4xxCount = errCount
				}
			}
			if errAuth >= sp.ErrorOracleAuthFailMean {
				si.AuthFailStreak = count
			}
		}
		if mut := s.Centroid[DimSVecActionMutability]; mut > 0 && mut >= sp.ErrorOraclePostMin {
			si.PostReqCount = int(math.Round(float64(count) * float64(svecClamp01(
				(float64(mut)-float64(sp.ErrorOraclePostBase))/float64(sp.ErrorOraclePostSpan)))))
		}
	}
	si.ParamMutationRate = svecClamp01(float64(s.UniqueFocusVals) / float64(max(count, 1)))
	attackVecs := 0
	for d := DimSVecCueSQLi; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if s.Peak[d] >= sp.ErrorOracleAttackPeak {
			attackVecs++
		}
	}
	si.DistinctAttackVectors = attackVecs
	si.ClaimedBrowserUA = s.Centroid[DimSVecBrowserNegotiation] >= sp.ErrorOracleBrowserMin &&
		s.Centroid[DimSVecAutomationTool] < sp.ErrorOracleAutomationMax
	si.FollowedHiddenClue = false
	if count >= 2 && s.Features[DimClusterIATMeanLog] > 0 {
		meanMs := math.Expm1(float64(s.Features[DimClusterIATMeanLog]) * math.Log1p(clusterIATScaleMs))
		if meanMs > 0 {
			si.DurationMs = meanMs * float64(count-1)
		}
		reg := float64(s.Features[DimClusterIATRegularity])
		cv := 0.0
		if reg > 0 && reg < 1 {
			cv = (1 - reg) / clusterIATCVFactor
		}
		n := count - 1
		if n > 64 {
			n = 64
		}
		if n > 0 {
			si.RequestIATMs = make([]float64, n)
			for i := range si.RequestIATMs {
				if n == 1 || i%2 == 0 {
					si.RequestIATMs[i] = meanMs * (1 + cv)
				} else {
					si.RequestIATMs[i] = meanMs * (1 - cv)
				}
			}
		}
	}
	si.IncompleteHeaders = s.IncompleteCount > 0
	return si
}

// ClusterStateSummaries prototypes spherical clustering of detached cluster
// centroids using the shared ClusterAndTagSlices engine.
func ClusterStateSummaries(summaries []StateClusterSummary, cfg ClusterConfig) ClusterReport {
	if len(summaries) == 0 {
		return ClusterReport{}
	}
	raw := make([][]float32, len(summaries))
	for i := range summaries {
		raw[i] = summaries[i].Centroid[:]
	}
	cfg.InputDim = DimSVec
	return ClusterAndTagSlices(raw, nil, cfg)
}
