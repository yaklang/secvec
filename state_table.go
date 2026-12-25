// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"math/bits"
	"sync"
	"time"
)

// ==================== 3-View 4/8-Way Set-Associative State Bucketing ====================

type ClusterViewKind uint8

const (
	ClusterViewActor ClusterViewKind = iota
	ClusterViewRouteShape
	ClusterViewCampaign
)

const (
	stateShardBits      = 6
	stateShardCount     = 1 << stateShardBits
	stateShardMask      = stateShardCount - 1
	stateMaxLocatorBits = 32
	stateMaxSetBits     = stateMaxLocatorBits - stateShardBits
)

// StateMergePolicy controls in-set spherical cosine merge weights and
// similarity gates for RouteChild and Campaign views. Zero-valued fields are
// filled from DefaultStateMergePolicy() by normalizeStateClusterConfig.
type StateMergePolicy struct {
	// RouteChild view (S2 endpoint, S3 focus, S4 cues/outcome).
	RouteChildEndpointWeight        float32
	RouteChildFocusWeight           float32
	RouteChildCueWeight             float32
	RouteChildEndpointMinCosine     float32
	RouteChildFocusMinCosine        float32
	RouteChildMinCosine             float32
	RouteChildEvictVictimDecayFloor uint32

	// Campaign view (S1 client, optional S2 endpoint, S3 focus, S4 cues).
	CampaignClientWeight      float32
	CampaignEndpointWeight    float32
	CampaignFocusWeight       float32
	CampaignCueWeight         float32
	CampaignClientMinCosine   float32
	CampaignEndpointMinCosine float32
	CampaignFocusMinCosine    float32
	CampaignCueMinCosine      float32
	CampaignMinCosine         float32
}

// DefaultStateMergePolicy returns the battle-tested cluster merge policy.
func DefaultStateMergePolicy() StateMergePolicy {
	return StateMergePolicy{
		RouteChildEndpointWeight:        .25,
		RouteChildFocusWeight:           .45,
		RouteChildCueWeight:             .30,
		RouteChildEndpointMinCosine:     .80,
		RouteChildFocusMinCosine:        .85,
		RouteChildMinCosine:             .88,
		RouteChildEvictVictimDecayFloor: 1,
		CampaignClientWeight:            .35,
		CampaignEndpointWeight:          0,
		CampaignFocusWeight:             .30,
		CampaignCueWeight:               .35,
		CampaignClientMinCosine:         .78,
		CampaignEndpointMinCosine:       0,
		CampaignFocusMinCosine:          .82,
		CampaignCueMinCosine:            .85,
		CampaignMinCosine:               .85,
	}
}

// StateSignalPolicy controls live inline anomaly detection thresholds. Zero
// values are filled from DefaultStateSignalPolicy() during normalization.
type StateSignalPolicy struct {
	// Sub-threshold blind-probe variance detector.
	SubThresholdMinObs       uint32
	SubThresholdMinFocusVals uint32
	SubThresholdMinCueStd    float32
	SubThresholdPeakCue      float32
	SubThresholdMeanCue      float32 // optional; <=0 disables

	// Sequential integer ID enumeration detector.
	SequentialIDMinObs         uint32
	SequentialIDMinTransitions uint32
	SequentialIDMinDynNumeric  float32
	SequentialIDMonotonicity   float32
	SequentialIDBlockAuthFails uint32
	SequentialIDBlockMinObs    uint32
	SequentialIDMaxStep        int64
	MultiTargetMinRoutes       uint32

	// Credential stuffing detector.
	CredentialStuffingMinObs         uint32
	CredentialStuffingMinAuthFails   uint32
	CredentialStuffingMeanAutomation float32
	CredentialStuffingMinRegularity  float32

	// Automated cadence detector.
	AutomationMinObs        uint32
	AutomationMeanTool      float32
	AutomationBrowserMin    float32
	AutomationTLSMax        float32
	AutomationRegularityMin float32
	AutomationBeaconMin     float32
	AutomationAICadenceMin  float32
	AutomationBlockPeakCue  float32

	// Shared IP / untrusted session aggregation.
	SharedIPSessionThreshold   uint32
	UntrustedIPMinSessions     uint32
	UntrustedIPMinAuthFails    uint32
	UntrustedIPChurnSessions   uint32
	UntrustedIPChurnMultiplier uint32

	// Campaign sparse gate and anchor tiering.
	CampaignGateEvasion    float32
	CampaignGateFraming    float32
	CampaignAutoTier2      float32
	CampaignAutoTier1      float32
	CampaignLocationTier2  float32
	CampaignLocationTier1  float32
	CampaignMutabilityTier float32

	// Distributed campaign detector.
	DistributedCampaignMinObs      uint32
	DistributedCampaignMinActors   uint32
	DistributedCampaignPeakCue     float32
	DistributedCampaignMeanEvasion float32
	DistributedCampaignMeanBracket float32

	// Rare-route outlier detector.
	RareRouteMinParentCount uint32
	RareRouteMaxShare       float32
	RareRouteMinPeakCue     float32
	RareRouteMinDeviation   float32

	// Encoding mutation and post/action gates.
	EncodingMutationMinBits uint32
	ActionMutabilityPostMin float32

	// Error oracle and SessionInfo bridge thresholds.
	ErrorOracleMinObs        uint32
	ErrorOracleMeanRespErr   float32
	ErrorOracleAuthFailMean  float32
	ErrorOracle5xxMean       float32
	ErrorOraclePostMin       float32
	ErrorOraclePostBase      float32
	ErrorOraclePostSpan      float32
	ErrorOracleAttackPeak    float32
	ErrorOracleBrowserMin    float32
	ErrorOracleAutomationMax float32

	// Benign auto-resolution guards.
	BenignMaxAuthFailShare  float32
	BenignMaxStatus5xxShare float32
}

// DefaultStateSignalPolicy returns the battle-tested inline signal policy.
func DefaultStateSignalPolicy() StateSignalPolicy {
	return StateSignalPolicy{
		SubThresholdMinObs:               5,
		SubThresholdMinFocusVals:         4,
		SubThresholdMinCueStd:            .18,
		SubThresholdPeakCue:              .22,
		SubThresholdMeanCue:              0,
		SequentialIDMinObs:               6,
		SequentialIDMinTransitions:       4,
		SequentialIDMinDynNumeric:        .80,
		SequentialIDMonotonicity:         .75,
		SequentialIDBlockAuthFails:       2,
		SequentialIDBlockMinObs:          10,
		SequentialIDMaxStep:              4,
		MultiTargetMinRoutes:             5,
		CredentialStuffingMinObs:         6,
		CredentialStuffingMinAuthFails:   5,
		CredentialStuffingMeanAutomation: .65,
		CredentialStuffingMinRegularity:  .75,
		AutomationMinObs:                 8,
		AutomationMeanTool:               .75,
		AutomationBrowserMin:             .35,
		AutomationTLSMax:                 .20,
		AutomationRegularityMin:          .75,
		AutomationBeaconMin:              .65,
		AutomationAICadenceMin:           .75,
		AutomationBlockPeakCue:           .25,
		SharedIPSessionThreshold:         4,
		UntrustedIPMinSessions:           3,
		UntrustedIPMinAuthFails:          3,
		UntrustedIPChurnSessions:         8,
		UntrustedIPChurnMultiplier:       2,
		CampaignGateEvasion:              .45,
		CampaignGateFraming:              .50,
		CampaignAutoTier2:                .88,
		CampaignAutoTier1:                .35,
		CampaignLocationTier2:            .70,
		CampaignLocationTier1:            .45,
		CampaignMutabilityTier:           .45,
		DistributedCampaignMinObs:        6,
		DistributedCampaignMinActors:     5,
		DistributedCampaignPeakCue:       .25,
		DistributedCampaignMeanEvasion:   .45,
		DistributedCampaignMeanBracket:   .20,
		RareRouteMinParentCount:          20,
		RareRouteMaxShare:                .08,
		RareRouteMinPeakCue:              .35,
		RareRouteMinDeviation:            .18,
		EncodingMutationMinBits:          0,
		ActionMutabilityPostMin:          .45,
		ErrorOracleMinObs:                1,
		ErrorOracleMeanRespErr:           .55,
		ErrorOracleAuthFailMean:          .60,
		ErrorOracle5xxMean:               .92,
		ErrorOraclePostMin:               .45,
		ErrorOraclePostBase:              .15,
		ErrorOraclePostSpan:              .80,
		ErrorOracleAttackPeak:            .20,
		ErrorOracleBrowserMin:            .50,
		ErrorOracleAutomationMax:         .50,
		BenignMaxAuthFailShare:           .25,
		BenignMaxStatus5xxShare:          .25,
	}
}

func normalizeStateMergePolicy(p, def StateMergePolicy) StateMergePolicy {
	if p.RouteChildEndpointWeight <= 0 {
		p.RouteChildEndpointWeight = def.RouteChildEndpointWeight
	}
	if p.RouteChildFocusWeight <= 0 {
		p.RouteChildFocusWeight = def.RouteChildFocusWeight
	}
	if p.RouteChildCueWeight <= 0 {
		p.RouteChildCueWeight = def.RouteChildCueWeight
	}
	if p.RouteChildEndpointMinCosine <= 0 {
		p.RouteChildEndpointMinCosine = def.RouteChildEndpointMinCosine
	}
	if p.RouteChildFocusMinCosine <= 0 {
		p.RouteChildFocusMinCosine = def.RouteChildFocusMinCosine
	}
	if p.RouteChildMinCosine <= 0 {
		p.RouteChildMinCosine = def.RouteChildMinCosine
	}
	if p.RouteChildEvictVictimDecayFloor == 0 {
		p.RouteChildEvictVictimDecayFloor = def.RouteChildEvictVictimDecayFloor
	}
	if p.CampaignClientWeight <= 0 {
		p.CampaignClientWeight = def.CampaignClientWeight
	}
	if p.CampaignEndpointWeight < 0 {
		p.CampaignEndpointWeight = def.CampaignEndpointWeight
	}
	if p.CampaignFocusWeight <= 0 {
		p.CampaignFocusWeight = def.CampaignFocusWeight
	}
	if p.CampaignCueWeight <= 0 {
		p.CampaignCueWeight = def.CampaignCueWeight
	}
	if p.CampaignClientMinCosine <= 0 {
		p.CampaignClientMinCosine = def.CampaignClientMinCosine
	}
	if p.CampaignEndpointMinCosine < 0 {
		p.CampaignEndpointMinCosine = def.CampaignEndpointMinCosine
	}
	if p.CampaignFocusMinCosine <= 0 {
		p.CampaignFocusMinCosine = def.CampaignFocusMinCosine
	}
	if p.CampaignCueMinCosine <= 0 {
		p.CampaignCueMinCosine = def.CampaignCueMinCosine
	}
	if p.CampaignMinCosine <= 0 {
		p.CampaignMinCosine = def.CampaignMinCosine
	}
	return p
}

func normalizeStateSignalPolicy(p, def StateSignalPolicy) StateSignalPolicy {
	if p.SubThresholdMinObs == 0 {
		p.SubThresholdMinObs = def.SubThresholdMinObs
	}
	if p.SubThresholdMinFocusVals == 0 {
		p.SubThresholdMinFocusVals = def.SubThresholdMinFocusVals
	}
	if p.SubThresholdMinCueStd <= 0 {
		p.SubThresholdMinCueStd = def.SubThresholdMinCueStd
	}
	if p.SubThresholdPeakCue <= 0 {
		p.SubThresholdPeakCue = def.SubThresholdPeakCue
	}
	if p.SubThresholdMeanCue < 0 {
		p.SubThresholdMeanCue = def.SubThresholdMeanCue
	}
	if p.SequentialIDMinObs == 0 {
		p.SequentialIDMinObs = def.SequentialIDMinObs
	}
	if p.SequentialIDMinTransitions == 0 {
		p.SequentialIDMinTransitions = def.SequentialIDMinTransitions
	}
	if p.SequentialIDMinDynNumeric <= 0 {
		p.SequentialIDMinDynNumeric = def.SequentialIDMinDynNumeric
	}
	if p.SequentialIDMonotonicity <= 0 {
		p.SequentialIDMonotonicity = def.SequentialIDMonotonicity
	}
	if p.SequentialIDBlockAuthFails == 0 {
		p.SequentialIDBlockAuthFails = def.SequentialIDBlockAuthFails
	}
	if p.SequentialIDBlockMinObs == 0 {
		p.SequentialIDBlockMinObs = def.SequentialIDBlockMinObs
	}
	if p.SequentialIDMaxStep == 0 {
		p.SequentialIDMaxStep = def.SequentialIDMaxStep
	}
	if p.MultiTargetMinRoutes == 0 {
		p.MultiTargetMinRoutes = def.MultiTargetMinRoutes
	}
	if p.CredentialStuffingMinObs == 0 {
		p.CredentialStuffingMinObs = def.CredentialStuffingMinObs
	}
	if p.CredentialStuffingMinAuthFails == 0 {
		p.CredentialStuffingMinAuthFails = def.CredentialStuffingMinAuthFails
	}
	if p.CredentialStuffingMeanAutomation <= 0 {
		p.CredentialStuffingMeanAutomation = def.CredentialStuffingMeanAutomation
	}
	if p.CredentialStuffingMinRegularity <= 0 {
		p.CredentialStuffingMinRegularity = def.CredentialStuffingMinRegularity
	}
	if p.AutomationMinObs == 0 {
		p.AutomationMinObs = def.AutomationMinObs
	}
	if p.AutomationMeanTool <= 0 {
		p.AutomationMeanTool = def.AutomationMeanTool
	}
	if p.AutomationBrowserMin <= 0 {
		p.AutomationBrowserMin = def.AutomationBrowserMin
	}
	if p.AutomationTLSMax <= 0 {
		p.AutomationTLSMax = def.AutomationTLSMax
	}
	if p.AutomationRegularityMin <= 0 {
		p.AutomationRegularityMin = def.AutomationRegularityMin
	}
	if p.AutomationBeaconMin <= 0 {
		p.AutomationBeaconMin = def.AutomationBeaconMin
	}
	if p.AutomationAICadenceMin <= 0 {
		p.AutomationAICadenceMin = def.AutomationAICadenceMin
	}
	if p.AutomationBlockPeakCue <= 0 {
		p.AutomationBlockPeakCue = def.AutomationBlockPeakCue
	}
	if p.SharedIPSessionThreshold == 0 {
		p.SharedIPSessionThreshold = def.SharedIPSessionThreshold
	}
	if p.UntrustedIPMinSessions == 0 {
		p.UntrustedIPMinSessions = def.UntrustedIPMinSessions
	}
	if p.UntrustedIPMinAuthFails == 0 {
		p.UntrustedIPMinAuthFails = def.UntrustedIPMinAuthFails
	}
	if p.UntrustedIPChurnSessions == 0 {
		p.UntrustedIPChurnSessions = def.UntrustedIPChurnSessions
	}
	if p.UntrustedIPChurnMultiplier == 0 {
		p.UntrustedIPChurnMultiplier = def.UntrustedIPChurnMultiplier
	}
	if p.CampaignGateEvasion <= 0 {
		p.CampaignGateEvasion = def.CampaignGateEvasion
	}
	if p.CampaignGateFraming <= 0 {
		p.CampaignGateFraming = def.CampaignGateFraming
	}
	if p.CampaignAutoTier2 <= 0 {
		p.CampaignAutoTier2 = def.CampaignAutoTier2
	}
	if p.CampaignAutoTier1 <= 0 {
		p.CampaignAutoTier1 = def.CampaignAutoTier1
	}
	if p.CampaignLocationTier2 <= 0 {
		p.CampaignLocationTier2 = def.CampaignLocationTier2
	}
	if p.CampaignLocationTier1 <= 0 {
		p.CampaignLocationTier1 = def.CampaignLocationTier1
	}
	if p.CampaignMutabilityTier <= 0 {
		p.CampaignMutabilityTier = def.CampaignMutabilityTier
	}
	if p.DistributedCampaignMinObs == 0 {
		p.DistributedCampaignMinObs = def.DistributedCampaignMinObs
	}
	if p.DistributedCampaignMinActors == 0 {
		p.DistributedCampaignMinActors = def.DistributedCampaignMinActors
	}
	if p.DistributedCampaignPeakCue <= 0 {
		p.DistributedCampaignPeakCue = def.DistributedCampaignPeakCue
	}
	if p.DistributedCampaignMeanEvasion <= 0 {
		p.DistributedCampaignMeanEvasion = def.DistributedCampaignMeanEvasion
	}
	if p.DistributedCampaignMeanBracket <= 0 {
		p.DistributedCampaignMeanBracket = def.DistributedCampaignMeanBracket
	}
	if p.RareRouteMinParentCount == 0 {
		p.RareRouteMinParentCount = def.RareRouteMinParentCount
	}
	if p.RareRouteMaxShare <= 0 {
		p.RareRouteMaxShare = def.RareRouteMaxShare
	}
	if p.RareRouteMinPeakCue <= 0 {
		p.RareRouteMinPeakCue = def.RareRouteMinPeakCue
	}
	if p.RareRouteMinDeviation <= 0 {
		p.RareRouteMinDeviation = def.RareRouteMinDeviation
	}
	if p.EncodingMutationMinBits < 0 {
		p.EncodingMutationMinBits = def.EncodingMutationMinBits
	}
	if p.ActionMutabilityPostMin <= 0 {
		p.ActionMutabilityPostMin = def.ActionMutabilityPostMin
	}
	if p.ErrorOracleMinObs == 0 {
		p.ErrorOracleMinObs = def.ErrorOracleMinObs
	}
	if p.ErrorOracleMeanRespErr <= 0 {
		p.ErrorOracleMeanRespErr = def.ErrorOracleMeanRespErr
	}
	if p.ErrorOracleAuthFailMean <= 0 {
		p.ErrorOracleAuthFailMean = def.ErrorOracleAuthFailMean
	}
	if p.ErrorOracle5xxMean <= 0 {
		p.ErrorOracle5xxMean = def.ErrorOracle5xxMean
	}
	if p.ErrorOraclePostMin <= 0 {
		p.ErrorOraclePostMin = def.ErrorOraclePostMin
	}
	if p.ErrorOraclePostBase <= 0 {
		p.ErrorOraclePostBase = def.ErrorOraclePostBase
	}
	if p.ErrorOraclePostSpan <= 0 {
		p.ErrorOraclePostSpan = def.ErrorOraclePostSpan
	}
	if p.ErrorOracleAttackPeak <= 0 {
		p.ErrorOracleAttackPeak = def.ErrorOracleAttackPeak
	}
	if p.ErrorOracleBrowserMin <= 0 {
		p.ErrorOracleBrowserMin = def.ErrorOracleBrowserMin
	}
	if p.ErrorOracleAutomationMax <= 0 {
		p.ErrorOracleAutomationMax = def.ErrorOracleAutomationMax
	}
	if p.BenignMaxAuthFailShare <= 0 {
		p.BenignMaxAuthFailShare = def.BenignMaxAuthFailShare
	}
	if p.BenignMaxStatus5xxShare <= 0 {
		p.BenignMaxStatus5xxShare = def.BenignMaxStatus5xxShare
	}
	return p
}

// StateClusterConfig bounds all fixed-memory hash tables. Every slot count is
// rounded up to a power-of-two number of sets across 64 shards so a random-key
// flood can never grow memory.
type StateClusterConfig struct {
	ActorSlots          int
	IPCompanionSlots    int
	RouteParentSlots    int
	RouteChildSlots     int
	CampaignSlots       int
	CampaignMinCue      float32
	MinBenignActors     uint32
	MaxDilutionSpike    float32
	DisableVectorMerge  bool
	VectorMergeCosine   float32
	HalfLife            time.Duration
	IdleExpire          time.Duration
	DisableDecay        bool
	MergePolicy         StateMergePolicy
	SignalPolicy        StateSignalPolicy
	Model               *StateClusterModel
	DisableDefaultModel bool
	RawResolver         RawResolverFunc
}

func DefaultStateClusterConfig() StateClusterConfig {
	return StateClusterConfig{
		ActorSlots:        8192,
		IPCompanionSlots:  4096,
		RouteParentSlots:  2048,
		RouteChildSlots:   8192,
		CampaignSlots:     4096,
		CampaignMinCue:    .12,
		MinBenignActors:   3,
		MaxDilutionSpike:  .35,
		VectorMergeCosine: .88,
		HalfLife:          2 * time.Minute,
		IdleExpire:        10 * time.Minute,
		MergePolicy:       DefaultStateMergePolicy(),
		SignalPolicy:      DefaultStateSignalPolicy(),
	}
}

type clusterSlot struct {
	key        uint64
	parentKey  uint64
	ipKey      uint64
	count      uint32
	totalObs   uint32
	lastSeenNs int64

	moments svecMoments
	timing  welfordTiming

	uniqueActors    cardinalitySketch64
	uniqueRoutes    cardinalitySketch64
	uniqueTargets   cardinalitySketch64
	uniqueFocusVals cardinalitySketch64
	encodingUnion   StateEncodingMask
	flagsUnion      StateFlags
	alertCount      uint32
	reviewCount     uint32
	authFailCount   uint32
	status4xxCount  uint32
	status5xxCount  uint32
	postCount       uint32
	incompleteCount uint32
	maxSessionsOnIP uint32
	prevIntID       int64
	prevIntActorID  uint64
	hasPrevIntID    bool
	intTransitions  uint32
	monotonicSteps  uint32
	hardBlockBenign bool
	resolvedBenign  bool
	reps            [3]uint64
	bestCueRisk     float32
	maxDeviation    float32
	modelCache      slotModelCache
}

type ipCompanionSlot struct {
	key        uint64
	count      uint32
	lastSeenNs int64
	authFails  uint32
	sessions   cardinalitySketch64
}

// 64-way lock-striped shards with cache-line padding. Each shard owns its own
// stats counters so hot updates never bounce a global atomic cache line.
type ipShard struct {
	mu              sync.Mutex
	sets            [][4]ipCompanionSlot
	setMask         uint64
	ipEvictions     uint64
	expiredReclaims uint64
	_               [64]byte
}

type actorShard struct {
	mu              sync.Mutex
	sets            [][4]clusterSlot
	setMask         uint64
	actorEvictions  uint64
	expiredReclaims uint64
	maxSeenNs       int64
	_               [64]byte
}

type routeShard struct {
	mu               sync.Mutex
	parents          [][4]clusterSlot
	parentSetMask    uint64
	children         [][8]clusterSlot
	childSetMask     uint64
	childSetBits     uint8
	childLocatorMask uint64
	observations     uint64
	parentEvictions  uint64
	childEvictions   uint64
	campaignSkipped  uint64
	expiredReclaims  uint64
	maxSeenNs        int64
	_                [64]byte
}

type campShard struct {
	mu              sync.Mutex
	sets            [][8]clusterSlot
	setMask         uint64
	setBits         uint8
	locatorMask     uint64
	campaignEvict   uint64
	expiredReclaims uint64
	maxSeenNs       int64
	_               [64]byte
}

func clusterSetCount(slots int) int {
	if slots <= 0 {
		slots = 4
	}
	n := (slots + 3) / 4
	if n < 1 {
		n = 1
	}
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

func clusterSetCount8(slots int) int {
	if slots <= 0 {
		slots = 8
	}
	n := (slots + 7) / 8
	if n < 1 {
		n = 1
	}
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

func shardSetCount(totalSets int) (int, uint64) {
	per := totalSets / stateShardCount
	if per < 1 {
		per = 1
	}
	maxPer := 1 << stateMaxSetBits
	if per > maxPer {
		per = maxPer
	}
	return per, uint64(per - 1)
}

func locatorMaskForSetBits(setBits uint8) uint64 {
	total := uint(stateShardBits) + uint(setBits)
	if total >= 64 {
		return ^uint64(0)
	}
	return (uint64(1) << total) - 1
}

func normalizeStateClusterConfig(cfg StateClusterConfig) StateClusterConfig {
	def := DefaultStateClusterConfig()
	if cfg.ActorSlots <= 0 {
		cfg.ActorSlots = def.ActorSlots
	}
	if cfg.IPCompanionSlots <= 0 {
		cfg.IPCompanionSlots = def.IPCompanionSlots
	}
	if cfg.RouteParentSlots <= 0 {
		cfg.RouteParentSlots = def.RouteParentSlots
	}
	if cfg.RouteChildSlots <= 0 {
		cfg.RouteChildSlots = def.RouteChildSlots
	}
	if cfg.CampaignSlots <= 0 {
		cfg.CampaignSlots = def.CampaignSlots
	}
	if cfg.CampaignMinCue <= 0 {
		cfg.CampaignMinCue = def.CampaignMinCue
	}
	if cfg.MinBenignActors == 0 {
		cfg.MinBenignActors = def.MinBenignActors
	}
	if cfg.MaxDilutionSpike <= 0 {
		cfg.MaxDilutionSpike = def.MaxDilutionSpike
	}
	legacyCosine := cfg.VectorMergeCosine
	userChildCosine := cfg.MergePolicy.RouteChildMinCosine
	cfg.MergePolicy = normalizeStateMergePolicy(cfg.MergePolicy, def.MergePolicy)
	cfg.SignalPolicy = normalizeStateSignalPolicy(cfg.SignalPolicy, def.SignalPolicy)
	if userChildCosine > 0 {
		cfg.MergePolicy.RouteChildMinCosine = userChildCosine
	} else if legacyCosine > 0 {
		cfg.MergePolicy.RouteChildMinCosine = legacyCosine
	}
	cfg.VectorMergeCosine = cfg.MergePolicy.RouteChildMinCosine
	if cfg.HalfLife <= 0 {
		cfg.HalfLife = def.HalfLife
	}
	if cfg.IdleExpire <= 0 {
		cfg.IdleExpire = def.IdleExpire
	}
	return cfg
}

type StateTableStats struct {
	Observations         uint64
	Evictions            uint64
	ActorEvictions       uint64
	IPEvictions          uint64
	RouteParentEvictions uint64
	RouteChildEvictions  uint64
	CampaignEvictions    uint64
	CampaignSkipped      uint64
	ExpiredReclaims      uint64
}

// StateClusterRefs identifies the slots touched by one observation.
type StateClusterRefs struct {
	ActorKey         uint64
	ParentRouteKey   uint64
	RouteKey         uint64
	CampaignKey      uint64
	IPKey            uint64
	ActorCount       uint32
	ParentRouteCount uint32
	RouteCount       uint32
	CampaignCount    uint32
}

type StateLiveAction uint8

const (
	StateActionNone StateLiveAction = iota
	StateActionAutoResolveBenign
	StateActionEscalateReview
	StateActionEscalateBlock
)

type StateAnomalyFlags uint16

const (
	StateSignalNone       StateAnomalyFlags = 0
	StateSignalBlindProbe StateAnomalyFlags = 1 << iota
	StateSignalSequentialIDOR
	StateSignalCredentialStuffing
	StateSignalDistributedCampaign
	StateSignalRareRouteOutlier
	StateSignalAutomatedCadence
	StateSignalReconScan
)

type StateLiveAssessment struct {
	Refs                  StateClusterRefs
	Action                StateLiveAction
	ThreatFamily          StateThreatFamily
	Signals               StateAnomalyFlags
	TriggerView           ClusterViewKind
	TriggerKey            uint64
	RouteMayResolveBenign bool
	JustResolvedBenign    bool
	ModelEvaluated        bool
}

func (a *StateLiveAssessment) addSignal(sig StateAnomalyFlags, action StateLiveAction, view ClusterViewKind, key uint64) {
	a.addSignalWithFamily(sig, action, view, key, StateThreatNone)
}

func (a *StateLiveAssessment) addSignalWithFamily(sig StateAnomalyFlags, action StateLiveAction, view ClusterViewKind, key uint64, family StateThreatFamily) {
	a.Signals |= sig
	if family == StateThreatNone {
		family = stateSignalThreatFamily(sig)
	}
	if action > a.Action {
		a.Action = action
		a.TriggerView = view
		a.TriggerKey = key
		if family != StateThreatNone {
			a.ThreatFamily = family
		}
	} else if a.Action == action && a.TriggerKey == 0 && action > StateActionNone {
		a.TriggerView = view
		a.TriggerKey = key
	}
	if a.ThreatFamily == StateThreatNone && family != StateThreatNone {
		a.ThreatFamily = family
	}
}

// StateClusterer is a fixed-memory, zero-allocation, 3-view bucketing engine.
// It is safe for concurrent use by many goroutines via 64-way shard striping.
type StateClusterer struct {
	initOnce sync.Once
	cfg      StateClusterConfig
	model    *StateClusterModel

	ipShards    [stateShardCount]ipShard
	actorShards [stateShardCount]actorShard
	routeShards [stateShardCount]routeShard
	campShards  [stateShardCount]campShard
}

func NewStateClusterer(cfgs ...StateClusterConfig) *StateClusterer {
	var cfg StateClusterConfig
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	} else {
		cfg = DefaultStateClusterConfig()
	}
	sc := &StateClusterer{cfg: cfg}
	sc.ensureInit()
	return sc
}

func (sc *StateClusterer) ensureInit() {
	if sc == nil {
		return
	}
	sc.initOnce.Do(func() {
		sc.cfg = normalizeStateClusterConfig(sc.cfg)
		if sc.cfg.Model != nil {
			sc.model = sc.cfg.Model
		} else if !sc.cfg.DisableDefaultModel {
			if m, err := DefaultStateClusterModel(); err == nil {
				sc.model = m
			}
		}
		ipSets, ipMask := shardSetCount(clusterSetCount(sc.cfg.IPCompanionSlots))
		actorSets, actorMask := shardSetCount(clusterSetCount(sc.cfg.ActorSlots))
		parentSets, parentMask := shardSetCount(clusterSetCount(sc.cfg.RouteParentSlots))
		childSets, childMask := shardSetCount(clusterSetCount8(sc.cfg.RouteChildSlots))
		campSets, campMask := shardSetCount(clusterSetCount8(sc.cfg.CampaignSlots))
		childSetBits := uint8(bits.Len64(childMask))
		childLocatorMask := locatorMaskForSetBits(childSetBits)
		campSetBits := uint8(bits.Len64(campMask))
		campLocatorMask := locatorMaskForSetBits(campSetBits)
		for i := 0; i < stateShardCount; i++ {
			sc.ipShards[i].sets = make([][4]ipCompanionSlot, ipSets)
			sc.ipShards[i].setMask = ipMask

			sc.actorShards[i].sets = make([][4]clusterSlot, actorSets)
			sc.actorShards[i].setMask = actorMask

			sc.routeShards[i].parents = make([][4]clusterSlot, parentSets)
			sc.routeShards[i].parentSetMask = parentMask
			sc.routeShards[i].children = make([][8]clusterSlot, childSets)
			sc.routeShards[i].childSetMask = childMask
			sc.routeShards[i].childSetBits = childSetBits
			sc.routeShards[i].childLocatorMask = childLocatorMask

			sc.campShards[i].sets = make([][8]clusterSlot, campSets)
			sc.campShards[i].setMask = campMask
			sc.campShards[i].setBits = campSetBits
			sc.campShards[i].locatorMask = campLocatorMask
		}
	})
}

// stampClusterLocatorKey stamps the owning shard and set index into the low
// locator bits of a raw key while preserving all higher key bits. It guarantees
// a non-zero stamped key even when every preserved bit is zero.
func stampClusterLocatorKey(rawKey, shardIdx, setIdx, locatorMask uint64) uint64 {
	stamped := (rawKey &^ locatorMask) | (setIdx << stateShardBits) | (shardIdx & stateShardMask)
	if stamped == 0 {
		stamped = 1 << 63
	}
	return stamped
}

// unpackClusterLocatorKey extracts the owning shard and set index from a
// stamped cluster locator key.
func unpackClusterLocatorKey(stampedKey, setMask uint64) (shardIdx, setIdx uint64) {
	shardIdx = stampedKey & stateShardMask
	setIdx = (stampedKey >> stateShardBits) & setMask
	return shardIdx, setIdx
}

func (sc *StateClusterer) Config() StateClusterConfig {
	if sc == nil {
		return normalizeStateClusterConfig(StateClusterConfig{})
	}
	sc.ensureInit()
	return sc.cfg
}

func slotExpired(s *clusterSlot, nowNs, idleNs int64) bool {
	if idleNs <= 0 || nowNs <= 0 || s.lastSeenNs <= 0 {
		return false
	}
	return nowNs-s.lastSeenNs >= idleNs
}

func slotExpiredAt(s *clusterSlot, refNs, idleNs int64) bool {
	if idleNs <= 0 || refNs <= 0 || s.lastSeenNs <= 0 {
		return false
	}
	return refNs-s.lastSeenNs >= idleNs
}

func ipSlotExpired(s *ipCompanionSlot, nowNs, idleNs int64) bool {
	if idleNs <= 0 || nowNs <= 0 || s.lastSeenNs <= 0 {
		return false
	}
	return nowNs-s.lastSeenNs >= idleNs
}

func scaleCountMin1(v uint32, factor float64) uint32 {
	if v == 0 {
		return 0
	}
	n := uint32(math.Round(float64(v) * factor))
	if n < 1 {
		n = 1
	}
	return n
}

func scaleCount(v uint32, factor float64) uint32 {
	if v == 0 {
		return 0
	}
	return uint32(math.Round(float64(v) * factor))
}

func applyLazyDecay(s *clusterSlot, nowNs int64, cfg *StateClusterConfig) {
	if s == nil || s.count == 0 || cfg.DisableDecay || cfg.HalfLife <= 0 {
		return
	}
	dt := nowNs - s.lastSeenNs
	if dt <= 0 {
		return
	}
	halfNs := int64(cfg.HalfLife)
	if halfNs <= 0 || dt < halfNs/2 {
		return
	}
	if cfg.IdleExpire > 0 && dt >= int64(cfg.IdleExpire) {
		return
	}
	factor := math.Exp2(-float64(dt) / float64(halfNs))
	s.count = scaleCountMin1(s.count, factor)
	if s.moments.count > 0 {
		s.moments.count = scaleCountMin1(s.moments.count, factor)
	}
	if s.timing.count > 0 {
		s.timing.count = scaleCountMin1(s.timing.count, factor)
		s.timing.m2 *= factor
		s.timing.aiBandHits = scaleCount(s.timing.aiBandHits, factor)
		if s.timing.aiBandHits > s.timing.count {
			s.timing.aiBandHits = s.timing.count
		}
	}
	f32 := float32(factor)
	for d := 0; d < DimSVec; d++ {
		if s.moments.m2[d] != 0 {
			s.moments.m2[d] *= f32
		}
	}
	s.alertCount = scaleCount(s.alertCount, factor)
	s.reviewCount = scaleCount(s.reviewCount, factor)
	s.authFailCount = scaleCount(s.authFailCount, factor)
	s.status4xxCount = scaleCount(s.status4xxCount, factor)
	s.status5xxCount = scaleCount(s.status5xxCount, factor)
	s.postCount = scaleCount(s.postCount, factor)
	s.incompleteCount = scaleCount(s.incompleteCount, factor)
	s.intTransitions = scaleCount(s.intTransitions, factor)
	s.monotonicSteps = scaleCount(s.monotonicSteps, factor)
}

const (
	victimEmpty uint8 = iota
	victimExpired
	victimEvicted
)

func effectiveSlotCount(s *clusterSlot, nowNs, halfNs int64, decay bool) uint32 {
	if s.count == 0 {
		return 0
	}
	if !decay || halfNs <= 0 {
		return s.count
	}
	dt := nowNs - s.lastSeenNs
	if dt < halfNs {
		return s.count
	}
	halves := dt / halfNs
	if halves > 31 {
		halves = 31
	}
	return s.count >> uint(halves)
}

func selectSlotVictim(set []clusterSlot, nowNs int64, cfg *StateClusterConfig) (int, uint8) {
	return selectSlotVictimFloor(set, nowNs, cfg, 1)
}

func selectSlotVictimFloor(set []clusterSlot, nowNs int64, cfg *StateClusterConfig, floor uint32) (int, uint8) {
	if floor == 0 {
		floor = 1
	}
	idleNs := int64(cfg.IdleExpire)
	for i := range set {
		s := &set[i]
		if s.count > 0 && slotExpired(s, nowNs, idleNs) {
			return i, victimExpired
		}
	}
	for i := range set {
		if set[i].count == 0 {
			return i, victimEmpty
		}
	}
	halfNs := int64(cfg.HalfLife)
	decay := !cfg.DisableDecay && halfNs > 0
	best := 0
	bestEff := effectiveSlotCount(&set[0], nowNs, halfNs, decay)
	bestLow := bestEff <= floor
	for i := 1; i < len(set); i++ {
		eff := effectiveSlotCount(&set[i], nowNs, halfNs, decay)
		low := eff <= floor
		if low && !bestLow {
			best, bestEff, bestLow = i, eff, true
			continue
		}
		if !low && bestLow {
			continue
		}
		if low && bestLow {
			if set[i].lastSeenNs < set[best].lastSeenNs {
				best = i
				bestEff = eff
			}
			continue
		}
		if eff < bestEff || (eff == bestEff && set[i].lastSeenNs < set[best].lastSeenNs) {
			best = i
			bestEff = eff
		}
	}
	return best, victimEvicted
}

func selectCompanionVictim(set []ipCompanionSlot, nowNs, idleNs int64) (int, uint8) {
	for i := range set {
		s := &set[i]
		if s.count > 0 && ipSlotExpired(s, nowNs, idleNs) {
			return i, victimExpired
		}
	}
	for i := range set {
		if set[i].count == 0 {
			return i, victimEmpty
		}
	}
	best := 0
	for i := 1; i < len(set); i++ {
		ci, cb := set[i].count, set[best].count
		if ci == 1 && cb != 1 {
			best = i
			continue
		}
		if ci != 1 && cb == 1 {
			continue
		}
		if ci < cb || (ci == cb && set[i].lastSeenNs < set[best].lastSeenNs) {
			best = i
		}
	}
	return best, victimEvicted
}

func touchSimpleSlot(set []clusterSlot, key uint64, nowNs int64, cfg *StateClusterConfig, expiredReclaims, evictions *uint64) *clusterSlot {
	idleNs := int64(cfg.IdleExpire)
	for i := range set {
		s := &set[i]
		if s.count > 0 && s.key == key {
			if slotExpired(s, nowNs, idleNs) {
				*s = clusterSlot{key: key, lastSeenNs: nowNs}
				*expiredReclaims = *expiredReclaims + 1
				return s
			}
			applyLazyDecay(s, nowNs, cfg)
			return s
		}
	}
	idx, kind := selectSlotVictim(set, nowNs, cfg)
	switch kind {
	case victimExpired:
		*expiredReclaims = *expiredReclaims + 1
	case victimEvicted:
		*evictions = *evictions + 1
	}
	s := &set[idx]
	*s = clusterSlot{key: key, lastSeenNs: nowNs}
	return s
}

func slotMaxCuePeak(s *clusterSlot) float32 {
	if s == nil {
		return 0
	}
	max := s.moments.peak[DimSVecCueSQLi]
	for d := DimSVecCueSQLi + 1; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if s.moments.peak[d] > max {
			max = s.moments.peak[d]
		}
	}
	return max
}

func clampCardToCount(est, count uint32) uint32 {
	if est > count {
		return count
	}
	return est
}

func (sc *StateClusterer) slotMayResolveBenign(s *clusterSlot) bool {
	if s == nil || s.count == 0 || s.hardBlockBenign {
		return false
	}
	if clampCardToCount(s.uniqueActors.Count(), s.count) < sc.cfg.MinBenignActors {
		return false
	}
	sp := &sc.cfg.SignalPolicy
	if float32(s.authFailCount)/float32(s.count) >= sp.BenignMaxAuthFailShare ||
		float32(s.status5xxCount)/float32(s.count) >= sp.BenignMaxStatus5xxShare {
		return false
	}
	maxSpike := sc.cfg.MaxDilutionSpike
	for d := DimSVecCueSQLi; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if s.moments.peak[d]-s.moments.mean[d] > maxSpike {
			return false
		}
	}
	return true
}

func (sc *StateClusterer) updateSlot(slot *clusterSlot, obs *StateObservation, v *SVec, actorID, routeParentKey, targetID, focusVal uint64, maxSess uint32, storedParentKey, ipKey uint64, isChild bool, view ClusterViewKind) {
	if slot == nil {
		return
	}
	if isChild {
		slot.parentKey = storedParentKey
	}
	if ipKey != 0 {
		slot.ipKey = ipKey
	}
	if slot.count == 0 {
		slot.reps[0] = obs.Envelope.RecordID
	}
	slot.count++
	if slot.totalObs != ^uint32(0) {
		slot.totalObs++
	}
	slot.lastSeenNs = obs.Envelope.TimestampNs
	dev := slot.moments.UpdateAndDeviation(v)
	slot.timing.Add(obs.Envelope.TimestampNs)
	env := &obs.Envelope
	flags := env.Flags()
	slot.encodingUnion |= env.EncodingMask()
	slot.flagsUnion |= flags
	slot.uniqueActors.Add(actorID)
	slot.uniqueRoutes.Add(routeParentKey)
	if flags&StateFlagHasPrimaryIntID != 0 || env.FieldAndValID != 0 {
		slot.uniqueTargets.Add(targetID)
	}
	if env.FieldAndValID != 0 {
		slot.uniqueFocusVals.Add(focusVal)
	}
	if maxSess > slot.maxSessionsOnIP {
		slot.maxSessionsOnIP = maxSess
	}
	if flags&StateFlagAlert != 0 {
		slot.alertCount++
	}
	if flags&StateFlagReview != 0 {
		slot.reviewCount++
	}
	if flags&StateFlagMayResolveBenign == 0 ||
		flags&(StateFlagAlert|StateFlagIncomplete|StateFlagProtocolAnomaly) != 0 {
		slot.hardBlockBenign = true
	}
	if flags&StateFlagIncomplete != 0 {
		slot.incompleteCount++
	}
	status := int(env.StatusCode())
	if status == 401 || status == 403 {
		slot.authFailCount++
	}
	if status >= 400 && status < 500 {
		slot.status4xxCount++
	} else if status >= 500 && status < 600 {
		slot.status5xxCount++
	}
	if v[DimSVecActionMutability] >= sc.cfg.SignalPolicy.ActionMutabilityPostMin {
		slot.postCount++
	}
	if flags&StateFlagHasPrimaryIntID != 0 {
		curr := env.PrimaryIntID
		sameActor := view != ClusterViewRouteShape || actorID == 0 || slot.prevIntActorID == actorID
		if slot.hasPrevIntID && sameActor && curr != slot.prevIntID {
			slot.intTransitions++
			diff := curr - slot.prevIntID
			if diff < 0 {
				diff = -diff
			}
			if diff >= 1 && diff <= sc.cfg.SignalPolicy.SequentialIDMaxStep {
				slot.monotonicSteps++
			}
		}
		slot.prevIntID = curr
		slot.prevIntActorID = actorID
		slot.hasPrevIntID = true
	}
	// Representative record #1: highest max(PrimaryRisk, peak cue).
	maxCue := v[DimSVecCueSQLi]
	for d := DimSVecCueSQLi + 1; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if v[d] > maxCue {
			maxCue = v[d]
		}
	}
	metric := v[DimSVecPrimaryRisk]
	if maxCue > metric {
		metric = maxCue
	}
	if slot.count == 1 || metric > slot.bestCueRisk {
		slot.bestCueRisk = metric
		slot.reps[1] = obs.Envelope.RecordID
	}
	// Representative record #2: largest squared deviation from running mean.
	if slot.count == 1 || dev > slot.maxDeviation {
		slot.maxDeviation = dev
		slot.reps[2] = obs.Envelope.RecordID
	}
}

func (sc *StateClusterer) touchIP(ipKey, session uint64, status int, ts int64) (maxSess, ipCount, ipAuthFails uint32) {
	sh := &sc.ipShards[ipKey&stateShardMask]
	sh.mu.Lock()
	set := sh.sets[(ipKey>>stateShardBits)&sh.setMask][:]
	idleNs := int64(sc.cfg.IdleExpire)
	var target *ipCompanionSlot
	for i := range set {
		s := &set[i]
		if s.count > 0 && s.key == ipKey {
			if ipSlotExpired(s, ts, idleNs) {
				*s = ipCompanionSlot{key: ipKey, lastSeenNs: ts}
				sh.expiredReclaims++
			}
			target = s
			break
		}
	}
	if target == nil {
		idx, kind := selectCompanionVictim(set, ts, idleNs)
		switch kind {
		case victimExpired:
			sh.expiredReclaims++
		case victimEvicted:
			sh.ipEvictions++
		}
		target = &set[idx]
		*target = ipCompanionSlot{key: ipKey, lastSeenNs: ts}
	}
	target.count++
	target.lastSeenNs = ts
	if session != 0 {
		target.sessions.Add(session)
	}
	if status == 401 || status == 403 {
		target.authFails++
	}
	maxSess = target.sessions.Count()
	ipCount = target.count
	ipAuthFails = target.authFails
	sh.mu.Unlock()
	return maxSess, ipCount, ipAuthFails
}

func (sc *StateClusterer) touchRouteChild(rs *routeShard, shardIdx, parentHash, parentKey, exactChildKey uint64, v *SVec, flags StateFlags, nowNs int64) *clusterSlot {
	cfg := &sc.cfg
	mp := &cfg.MergePolicy
	idleNs := int64(cfg.IdleExpire)
	var setIdx uint64
	if cfg.DisableVectorMerge {
		setIdx = (exactChildKey >> stateShardBits) & rs.childSetMask
	} else {
		setIdx = (parentHash >> stateShardBits) & rs.childSetMask
	}
	set := rs.children[setIdx][:]
	var lookupKey uint64
	if cfg.DisableVectorMerge {
		lookupKey = exactChildKey
	} else {
		lookupKey = stampClusterLocatorKey(exactChildKey, shardIdx, setIdx, rs.childLocatorMask)
	}
	for i := range set {
		s := &set[i]
		if s.count > 0 && s.parentKey == parentKey && s.key == lookupKey {
			if slotExpired(s, nowNs, idleNs) {
				*s = clusterSlot{key: lookupKey, parentKey: parentKey, lastSeenNs: nowNs}
				rs.expiredReclaims++
				return s
			}
			applyLazyDecay(s, nowNs, cfg)
			return s
		}
	}
	if !cfg.DisableVectorMerge {
		incomingAlert := flags&StateFlagAlert != 0
		incomingHardBlock := flags&StateFlagMayResolveBenign == 0 ||
			flags&(StateFlagAlert|StateFlagIncomplete|StateFlagProtocolAnomaly) != 0
		maxSpike := cfg.MaxDilutionSpike
		threshold := mp.RouteChildMinCosine
		var best *clusterSlot
		bestSim := float32(-1)
		for i := range set {
			s := &set[i]
			if s.count == 0 || s.parentKey != parentKey {
				continue
			}
			if slotExpired(s, nowNs, idleNs) {
				continue
			}
			if (s.alertCount > 0) != incomingAlert {
				continue
			}
			if s.hardBlockBenign != incomingHardBlock {
				continue
			}
			compatible := true
			for d := DimSVecCueSQLi; d <= DimSVecCueNoSQLPromptAuth; d++ {
				diff := s.moments.peak[d] - v[d]
				if diff < 0 {
					diff = -diff
				}
				if diff > maxSpike {
					compatible = false
					break
				}
				diff = s.moments.mean[d] - v[d]
				if diff < 0 {
					diff = -diff
				}
				if diff > maxSpike {
					compatible = false
					break
				}
			}
			if !compatible {
				continue
			}
			ca := s.moments.CentroidSVec()
			cosS2 := SVecSubspaceCosine(&ca, v, 16, 16)
			if cosS2 < mp.RouteChildEndpointMinCosine {
				continue
			}
			cosS3 := SVecSubspaceCosine(&ca, v, 32, 12)
			if cosS3 < mp.RouteChildFocusMinCosine {
				continue
			}
			cosS4 := svecZeroSafeCosine(&ca, v, 48, 16)
			sim := mp.RouteChildEndpointWeight*cosS2 + mp.RouteChildFocusWeight*cosS3 + mp.RouteChildCueWeight*cosS4
			if sim < threshold {
				continue
			}
			if sim > bestSim {
				bestSim = sim
				best = s
			}
		}
		if best != nil {
			applyLazyDecay(best, nowNs, cfg)
			return best
		}
	}
	idx, kind := selectSlotVictimFloor(set, nowNs, cfg, mp.RouteChildEvictVictimDecayFloor)
	switch kind {
	case victimExpired:
		rs.expiredReclaims++
	case victimEvicted:
		rs.childEvictions++
	}
	s := &set[idx]
	*s = clusterSlot{key: lookupKey, parentKey: parentKey, lastSeenNs: nowNs}
	return s
}

func (sc *StateClusterer) touchCampaign(cs *campShard, shardIdx, exactCampKey, campAnchor uint64, v *SVec, flags StateFlags, nowNs int64) *clusterSlot {
	cfg := &sc.cfg
	mp := &cfg.MergePolicy
	idleNs := int64(cfg.IdleExpire)
	var setIdx uint64
	if cfg.DisableVectorMerge {
		setIdx = (exactCampKey >> stateShardBits) & cs.setMask
	} else {
		setIdx = (campAnchor >> stateShardBits) & cs.setMask
	}
	set := cs.sets[setIdx][:]
	var lookupKey uint64
	if cfg.DisableVectorMerge {
		lookupKey = exactCampKey
	} else {
		lookupKey = stampClusterLocatorKey(exactCampKey, shardIdx, setIdx, cs.locatorMask)
	}
	for i := range set {
		s := &set[i]
		if s.count > 0 && s.key == lookupKey {
			if slotExpired(s, nowNs, idleNs) {
				*s = clusterSlot{key: lookupKey, lastSeenNs: nowNs}
				cs.expiredReclaims++
				return s
			}
			applyLazyDecay(s, nowNs, cfg)
			return s
		}
	}
	if !cfg.DisableVectorMerge {
		incomingAlert := flags&StateFlagAlert != 0
		var best *clusterSlot
		bestSim := float32(-1)
		for i := range set {
			s := &set[i]
			if s.count == 0 {
				continue
			}
			if slotExpired(s, nowNs, idleNs) {
				continue
			}
			if (s.alertCount > 0) != incomingAlert {
				continue
			}
			ca := s.moments.CentroidSVec()
			cosS1 := svecZeroSafeCosine(&ca, v, 0, 16)
			if cosS1 < mp.CampaignClientMinCosine {
				continue
			}
			cosS3 := SVecSubspaceCosine(&ca, v, 32, 12)
			if cosS3 < mp.CampaignFocusMinCosine {
				continue
			}
			cosS4 := svecZeroSafeCosine(&ca, v, 48, 16)
			if cosS4 < mp.CampaignCueMinCosine {
				continue
			}
			sim := mp.CampaignClientWeight*cosS1 + mp.CampaignFocusWeight*cosS3 + mp.CampaignCueWeight*cosS4
			if mp.CampaignEndpointWeight != 0 {
				cosS2 := SVecSubspaceCosine(&ca, v, 16, 16)
				if mp.CampaignEndpointMinCosine > 0 && cosS2 < mp.CampaignEndpointMinCosine {
					continue
				}
				sim += mp.CampaignEndpointWeight * cosS2
			}
			if sim < mp.CampaignMinCosine {
				continue
			}
			if sim > bestSim {
				bestSim = sim
				best = s
			}
		}
		if best != nil {
			applyLazyDecay(best, nowNs, cfg)
			return best
		}
	}
	idx, kind := selectSlotVictim(set, nowNs, cfg)
	switch kind {
	case victimExpired:
		cs.expiredReclaims++
	case victimEvicted:
		cs.campaignEvict++
	}
	s := &set[idx]
	*s = clusterSlot{key: lookupKey, lastSeenNs: nowNs}
	return s
}

func evaluateActorSignals(assess *StateLiveAssessment, s *clusterSlot, key uint64, sp *StateSignalPolicy) {
	count := s.count
	if count == 0 {
		return
	}
	maxPeak := slotMaxCuePeak(s)
	totalObs := max(count, s.totalObs)
	if count >= sp.SubThresholdMinObs && clampCardToCount(s.uniqueFocusVals.Count(), totalObs) >= sp.SubThresholdMinFocusVals {
		varMin := float32(float64(sp.SubThresholdMinCueStd) * float64(sp.SubThresholdMinCueStd))
		inv := float32(1) / float32(count)
		meanCueOK := true
		if sp.SubThresholdMeanCue > 0 {
			maxMean := s.moments.mean[DimSVecCueSQLi]
			for d := DimSVecCueSQLi + 1; d <= DimSVecCueNoSQLPromptAuth; d++ {
				if s.moments.mean[d] > maxMean {
					maxMean = s.moments.mean[d]
				}
			}
			meanCueOK = maxMean >= sp.SubThresholdMeanCue
		}
		encodingOK := true
		if sp.EncodingMutationMinBits > 0 {
			encodingOK = uint32(bits.OnesCount16(uint16(s.encodingUnion))) >= sp.EncodingMutationMinBits
		}
		if (s.moments.m2[DimSVecFocusQuoteImbalance]*inv >= varMin ||
			s.moments.m2[DimSVecFocusBracketDepth]*inv >= varMin ||
			s.moments.m2[DimSVecEvasionEncoding]*inv >= varMin) &&
			maxPeak >= sp.SubThresholdPeakCue && meanCueOK && encodingOK {
			assess.addSignal(StateSignalBlindProbe, StateActionEscalateBlock, ClusterViewActor, key)
		}
	}
	if count >= sp.SequentialIDMinObs && s.intTransitions >= sp.SequentialIDMinTransitions &&
		clampCardToCount(s.uniqueTargets.Count(), totalObs) >= sp.MultiTargetMinRoutes &&
		s.moments.mean[DimSVecDynSlotNumeric] >= sp.SequentialIDMinDynNumeric {
		if float32(s.monotonicSteps)/float32(s.intTransitions) >= sp.SequentialIDMonotonicity {
			action := StateActionEscalateReview
			if s.authFailCount >= sp.SequentialIDBlockAuthFails || count >= sp.SequentialIDBlockMinObs {
				action = StateActionEscalateBlock
			}
			assess.addSignal(StateSignalSequentialIDOR, action, ClusterViewActor, key)
		}
	}
	if count >= sp.CredentialStuffingMinObs && s.authFailCount >= sp.CredentialStuffingMinAuthFails {
		if s.maxSessionsOnIP >= sp.SharedIPSessionThreshold ||
			s.moments.mean[DimSVecAutomationTool] >= sp.CredentialStuffingMeanAutomation ||
			s.timing.Regularity() >= sp.CredentialStuffingMinRegularity {
			assess.addSignal(StateSignalCredentialStuffing, StateActionEscalateBlock, ClusterViewActor, key)
		}
	}
	if count >= sp.AutomationMinObs {
		auto := s.moments.mean[DimSVecAutomationTool]
		browser := s.moments.mean[DimSVecBrowserNegotiation]
		tls := s.moments.mean[DimSVecTLSStackCoherence]
		cadenceShape := auto >= sp.AutomationMeanTool ||
			(browser >= sp.AutomationBrowserMin && tls > 0 && tls <= sp.AutomationTLSMax)
		if cadenceShape {
			if s.timing.Regularity() >= sp.AutomationRegularityMin ||
				s.timing.JitterBeacon() >= sp.AutomationBeaconMin ||
				s.timing.AICadenceRatio() >= sp.AutomationAICadenceMin {
				action := StateActionEscalateReview
				if maxPeak >= sp.AutomationBlockPeakCue {
					action = StateActionEscalateBlock
				}
				assess.addSignal(StateSignalAutomatedCadence, action, ClusterViewActor, key)
			}
		}
	}
}

func findParentSlotLocked(sh *routeShard, parentKey uint64, refNs, idleNs int64) *clusterSlot {
	if parentKey == 0 {
		return nil
	}
	ph := svecMix64(parentKey)
	pset := &sh.parents[(ph>>stateShardBits)&sh.parentSetMask]
	for i := 0; i < 4; i++ {
		p := &pset[i]
		if p.count > 0 && p.key == parentKey {
			if slotExpiredAt(p, refNs, idleNs) {
				return nil
			}
			return p
		}
	}
	return nil
}

// ObserveLive processes one 128-byte StateObservation synchronously and
// returns both slot references and an inline stateful assessment. It performs
// zero heap allocations and never holds two shard locks at once.
func (sc *StateClusterer) ObserveLive(obs StateObservation) StateLiveAssessment {
	var assess StateLiveAssessment
	if sc == nil {
		return assess
	}
	sc.ensureInit()
	var v SVec = obs.Vec.Dequantize()
	env := &obs.Envelope
	flags := env.Flags()
	ts := obs.Envelope.TimestampNs
	sp := &sc.cfg.SignalPolicy
	var pendingRaw [3]statePendingRawResolver
	pendingRawN := 0

	ipKey := uint64(env.IPHash32())
	session := env.SessionHash
	actorID := session
	if actorID == 0 {
		actorID = ipKey
	}
	targetID := env.FieldAndValID
	if flags&StateFlagHasPrimaryIntID != 0 {
		if env.FieldAndValID != 0 {
			targetID = svecMix64((uint64(env.PrimaryIntID) * 0x9e3779b97f4a7c15) ^ env.FieldAndValID)
		} else {
			targetID = uint64(env.PrimaryIntID)
		}
	}
	focusVal := uint64(env.FocusValueHash())
	parentKey := env.ExactRouteKey
	if parentKey == 0 {
		parentKey = uint64(v.EndpointSoftLSH()) | (1 << 63)
	}
	status := int(env.StatusCode())

	var maxSess, ipCount, ipAuthFails uint32
	if ipKey != 0 {
		maxSess, ipCount, ipAuthFails = sc.touchIP(ipKey, session, status, ts)
		assess.Refs.IPKey = ipKey
	}

	// Actor view. Rejected credentials and high-churn rotating one-shot token
	// fuzzers on an IP aggregate by IP + client stack.
	untrustedSession := status == 401 ||
		(ipKey != 0 && maxSess >= sp.UntrustedIPMinSessions &&
			(ipAuthFails >= sp.UntrustedIPMinAuthFails ||
				((status == 0 || status >= 400 || flags&(StateFlagAlert|StateFlagProtocolAnomaly) != 0) &&
					maxSess >= sp.UntrustedIPChurnSessions && maxSess*sp.UntrustedIPChurnMultiplier >= ipCount)))
	var actorKey uint64
	if session != 0 && !untrustedSession {
		actorKey = svecMix64(0x9f66418aa8df5e4e ^ session)
	} else {
		actorKey = svecMix64(0xc1954daeeb6dcadd ^ (ipKey<<8 | uint64(obs.Vec.ClientSoftLSH())))
		actorID = ipKey
	}
	ash := &sc.actorShards[actorKey&stateShardMask]
	ash.mu.Lock()
	if ts > ash.maxSeenNs {
		ash.maxSeenNs = ts
	}
	aset := ash.sets[(actorKey>>stateShardBits)&ash.setMask][:]
	as := touchSimpleSlot(aset, actorKey, ts, &sc.cfg, &ash.expiredReclaims, &ash.actorEvictions)
	sc.updateSlot(as, &obs, &v, actorID, parentKey, targetID, focusVal, maxSess, 0, ipKey, false, ClusterViewActor)
	assess.Refs.ActorKey, assess.Refs.ActorCount = actorKey, as.count
	evaluateActorSignals(&assess, as, actorKey, sp)
	if sc.model != nil {
		pred, evaluated := sc.evaluateSlotModel(ClusterViewActor, as, nil, false)
		if evaluated {
			assess.ModelEvaluated = true
		}
		if pred.Action == StateActionEscalateReview && sc.cfg.RawResolver != nil && as.reps[0] != 0 && pendingRawN < len(pendingRaw) {
			pendingRaw[pendingRawN] = statePendingRawResolver{
				view:      ClusterViewActor,
				key:       as.key,
				fam:       pred.TopFamily,
				sig:       pred.Signals,
				mayBenign: false,
			}
			pendingRawN++
		} else {
			applyStateModelPrediction(&assess, ClusterViewActor, as, pred)
		}
	}
	ash.mu.Unlock()

	// Campaign sparse gate.
	maxCue := v[DimSVecCueSQLi]
	topCue := 0
	for i := 1; i < 8; i++ {
		c := v[DimSVecCueSQLi+i]
		if c > maxCue {
			maxCue = c
			topCue = i
		}
	}
	campEligible := maxCue >= sc.cfg.CampaignMinCue ||
		v[DimSVecEvasionEncoding] >= sp.CampaignGateEvasion ||
		v[DimSVecFramingHPPAnom] >= sp.CampaignGateFraming ||
		flags&(StateFlagAlert|StateFlagReview|StateFlagProtocolAnomaly) != 0
	if maxCue < sc.cfg.CampaignMinCue {
		topCue = 8
	}

	// Route-shape parent/child view.
	parentHash := svecMix64(parentKey)
	routeShardIdx := parentHash & stateShardMask
	posture := svecPostureSoftLSH(&v, flags)
	if flags&StateFlagMayResolveBenign != 0 {
		posture &^= 3
	}
	exactChildKey := svecMix64(parentKey ^ ((uint64(v.EndpointSoftLSH()) << 16) |
		(uint64(v.FocusSoftLSH()) << 8) | uint64(posture)))
	rsh := &sc.routeShards[routeShardIdx]
	rsh.mu.Lock()
	if ts > rsh.maxSeenNs {
		rsh.maxSeenNs = ts
	}
	rsh.observations++
	if !campEligible {
		rsh.campaignSkipped++
	}
	pset := rsh.parents[(parentHash>>stateShardBits)&rsh.parentSetMask][:]
	ps := touchSimpleSlot(pset, parentKey, ts, &sc.cfg, &rsh.expiredReclaims, &rsh.parentEvictions)
	sc.updateSlot(ps, &obs, &v, actorID, parentKey, targetID, focusVal, maxSess, 0, ipKey, false, ClusterViewRouteShape)
	assess.Refs.ParentRouteKey, assess.Refs.ParentRouteCount = parentKey, ps.count

	cs := sc.touchRouteChild(rsh, routeShardIdx, parentHash, parentKey, exactChildKey, &v, flags, ts)
	sc.updateSlot(cs, &obs, &v, actorID, parentKey, targetID, focusVal, maxSess, parentKey, ipKey, true, ClusterViewRouteShape)
	assess.Refs.RouteKey, assess.Refs.RouteCount = cs.key, cs.count

	routeSlotMay := sc.slotMayResolveBenign(cs)
	routeModelAuto := false
	if sc.model != nil {
		pred, evaluated := sc.evaluateSlotModel(ClusterViewRouteShape, cs, ps, routeSlotMay)
		if evaluated {
			assess.ModelEvaluated = true
		}
		if pred.Action == StateActionEscalateReview && sc.cfg.RawResolver != nil && cs.reps[0] != 0 && pendingRawN < len(pendingRaw) {
			pendingRaw[pendingRawN] = statePendingRawResolver{
				view:      ClusterViewRouteShape,
				key:       cs.key,
				fam:       pred.TopFamily,
				sig:       pred.Signals,
				mayBenign: routeSlotMay,
			}
			pendingRawN++
		} else {
			applyStateModelPrediction(&assess, ClusterViewRouteShape, cs, pred)
			routeModelAuto = pred.Action == StateActionAutoResolveBenign
		}
	}
	nowBenign := routeSlotMay && (sc.model == nil || routeModelAuto)
	if nowBenign {
		if !cs.resolvedBenign {
			cs.resolvedBenign = true
			assess.JustResolvedBenign = true
		}
	} else {
		cs.resolvedBenign = false
	}
	assess.RouteMayResolveBenign = nowBenign
	if cs.count >= 1 && cs.hardBlockBenign && ps.count >= sp.RareRouteMinParentCount && !nowBenign {
		ratio := float32(cs.count) / float32(ps.count)
		if ratio <= sp.RareRouteMaxShare && (slotMaxCuePeak(cs) >= sp.RareRouteMinPeakCue || cs.alertCount > 0) {
			cc := cs.moments.CentroidSVec()
			pc := ps.moments.CentroidSVec()
			dev := svecSubspaceDeviation(&cc, &pc, 32, 16)
			if d := svecSubspaceDeviation(&cc, &pc, 48, 16); d > dev {
				dev = d
			}
			if dev >= sp.RareRouteMinDeviation {
				assess.addSignal(StateSignalRareRouteOutlier, StateActionEscalateBlock, ClusterViewRouteShape, cs.key)
			}
		}
	}
	rsh.mu.Unlock()

	// Campaign view (sparse gate).
	if campEligible {
		exactCampKey := svecMix64((uint64(obs.Vec.ClientSoftLSH()) << 16) |
			(uint64(obs.Vec.FocusSoftLSH()) << 8) | uint64(topCue))
		var campShardIdx, campAnchor uint64
		if sc.cfg.DisableVectorMerge {
			campShardIdx = exactCampKey & stateShardMask
		} else {
			auto := v[DimSVecAutomationTool]
			autoTier := uint64(0)
			if auto >= sp.CampaignAutoTier2 {
				autoTier = 2
			} else if auto >= sp.CampaignAutoTier1 {
				autoTier = 1
			}
			loc := v[DimSVecFocusLocRole]
			locTier := uint64(0)
			if loc > sp.CampaignLocationTier2 {
				locTier = 2
			} else if loc > sp.CampaignLocationTier1 {
				locTier = 1
			}
			mutTier := uint64(0)
			if v[DimSVecActionMutability] >= sp.CampaignMutabilityTier {
				mutTier = 1
			}
			alertTier := uint64(0)
			if flags&StateFlagAlert != 0 {
				alertTier = 1
			}
			campAnchor = svecMix64(0x517cc1b727220a95 ^ (uint64(topCue) | (autoTier << 4) |
				(locTier << 6) | (mutTier << 8) | (alertTier << 9)))
			campShardIdx = campAnchor & stateShardMask
		}
		csh := &sc.campShards[campShardIdx]
		csh.mu.Lock()
		if ts > csh.maxSeenNs {
			csh.maxSeenNs = ts
		}
		camp := sc.touchCampaign(csh, campShardIdx, exactCampKey, campAnchor, &v, flags, ts)
		sc.updateSlot(camp, &obs, &v, actorID, parentKey, targetID, focusVal, maxSess, 0, ipKey, false, ClusterViewCampaign)
		assess.Refs.CampaignKey, assess.Refs.CampaignCount = camp.key, camp.count
		if sc.model != nil {
			pred, evaluated := sc.evaluateSlotModel(ClusterViewCampaign, camp, nil, false)
			if evaluated {
				assess.ModelEvaluated = true
			}
			if pred.Action == StateActionEscalateReview && sc.cfg.RawResolver != nil && camp.reps[0] != 0 && pendingRawN < len(pendingRaw) {
				pendingRaw[pendingRawN] = statePendingRawResolver{
					view:      ClusterViewCampaign,
					key:       camp.key,
					fam:       pred.TopFamily,
					sig:       pred.Signals,
					mayBenign: false,
				}
				pendingRawN++
			} else {
				applyStateModelPrediction(&assess, ClusterViewCampaign, camp, pred)
			}
		}
		if camp.count >= sp.DistributedCampaignMinObs && clampCardToCount(camp.uniqueActors.Count(), max(camp.count, camp.totalObs)) >= sp.DistributedCampaignMinActors {
			maxPeak := slotMaxCuePeak(camp)
			if maxPeak >= sp.DistributedCampaignPeakCue ||
				camp.moments.mean[DimSVecEvasionEncoding] >= sp.DistributedCampaignMeanEvasion ||
				camp.moments.mean[DimSVecFocusBracketDepth] >= sp.DistributedCampaignMeanBracket {
				assess.addSignal(StateSignalDistributedCampaign, StateActionEscalateBlock, ClusterViewCampaign, camp.key)
			}
		}
		csh.mu.Unlock()
	}

	// Resolve optional gray-zone raw-evidence callbacks only after every
	// shard lock has been released, so user callbacks can safely call back
	// into sc.InspectCluster without ever deadlocking a shard mutex.
	for i := 0; i < pendingRawN; i++ {
		p := &pendingRaw[i]
		summary, ok := sc.InspectCluster(p.view, p.key)
		resolved := StateActionNone
		if ok {
			resolved = sc.cfg.RawResolver(p.view, summary)
		}
		if applyResolvedStateAction(&assess, p.view, p.key, p.fam, p.sig, resolved, p.mayBenign) {
			if p.view == ClusterViewRouteShape && p.mayBenign {
				if !assess.RouteMayResolveBenign {
					assess.JustResolvedBenign = true
				}
				assess.RouteMayResolveBenign = true
			}
		}
	}

	// Monotonic safety law: alert observations never auto-resolve benign.
	if assess.RouteMayResolveBenign && assess.Signals == 0 &&
		flags&StateFlagAlert == 0 && flags&StateFlagReview != 0 &&
		assess.Action < StateActionEscalateReview {
		assess.Action = StateActionAutoResolveBenign
	}
	return assess
}

// Observe processes one 128-byte StateObservation in O(1) time with zero heap
// allocations and returns references to the affected buckets.
func (sc *StateClusterer) Observe(obs StateObservation) StateClusterRefs {
	if sc == nil {
		return StateClusterRefs{}
	}
	return sc.ObserveLive(obs).Refs
}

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
	benign := sc.slotMayResolveBenign(slot)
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

func (sc *StateClusterer) Reset() {
	if sc == nil {
		return
	}
	sc.ensureInit()
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.ipShards[i]
		sh.mu.Lock()
		for si := range sh.sets {
			sh.sets[si] = [4]ipCompanionSlot{}
		}
		sh.ipEvictions = 0
		sh.expiredReclaims = 0
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.actorShards[i]
		sh.mu.Lock()
		for si := range sh.sets {
			sh.sets[si] = [4]clusterSlot{}
		}
		sh.actorEvictions = 0
		sh.expiredReclaims = 0
		sh.maxSeenNs = 0
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.routeShards[i]
		sh.mu.Lock()
		for si := range sh.parents {
			sh.parents[si] = [4]clusterSlot{}
		}
		for si := range sh.children {
			sh.children[si] = [8]clusterSlot{}
		}
		sh.observations = 0
		sh.parentEvictions = 0
		sh.childEvictions = 0
		sh.campaignSkipped = 0
		sh.expiredReclaims = 0
		sh.maxSeenNs = 0
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.campShards[i]
		sh.mu.Lock()
		for si := range sh.sets {
			sh.sets[si] = [8]clusterSlot{}
		}
		sh.campaignEvict = 0
		sh.expiredReclaims = 0
		sh.maxSeenNs = 0
		sh.mu.Unlock()
	}
}

func (sc *StateClusterer) Stats() StateTableStats {
	var st StateTableStats
	if sc == nil {
		return st
	}
	sc.ensureInit()
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.ipShards[i]
		sh.mu.Lock()
		st.IPEvictions += sh.ipEvictions
		st.ExpiredReclaims += sh.expiredReclaims
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.actorShards[i]
		sh.mu.Lock()
		st.ActorEvictions += sh.actorEvictions
		st.ExpiredReclaims += sh.expiredReclaims
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.routeShards[i]
		sh.mu.Lock()
		st.Observations += sh.observations
		st.RouteParentEvictions += sh.parentEvictions
		st.RouteChildEvictions += sh.childEvictions
		st.CampaignSkipped += sh.campaignSkipped
		st.ExpiredReclaims += sh.expiredReclaims
		sh.mu.Unlock()
	}
	for i := 0; i < stateShardCount; i++ {
		sh := &sc.campShards[i]
		sh.mu.Lock()
		st.CampaignEvictions += sh.campaignEvict
		st.ExpiredReclaims += sh.expiredReclaims
		sh.mu.Unlock()
	}
	st.Evictions = st.IPEvictions + st.ActorEvictions + st.RouteParentEvictions +
		st.RouteChildEvictions + st.CampaignEvictions
	return st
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
