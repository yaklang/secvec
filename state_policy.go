// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math/bits"
	"time"
)

// ==================== 3-View 4/8-Way Set-Associative State Bucketing ====================

type ClusterViewKind uint8

const (
	ClusterViewActor ClusterViewKind = iota
	ClusterViewRouteShape
	ClusterViewCampaign
)

func (v ClusterViewKind) String() string {
	switch v {
	case ClusterViewActor:
		return "actor"
	case ClusterViewRouteShape:
		return "route_shape"
	case ClusterViewCampaign:
		return "campaign"
	default:
		return "unknown"
	}
}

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

const defaultSubThresholdMinObs uint32 = 5

// DefaultStateSignalPolicy returns the battle-tested inline signal policy.
func DefaultStateSignalPolicy() StateSignalPolicy {
	return StateSignalPolicy{
		SubThresholdMinObs:               defaultSubThresholdMinObs,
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
	ActorSlots            int
	IPCompanionSlots      int
	RouteParentSlots      int
	RouteChildSlots       int
	CampaignSlots         int
	CampaignMinCue        float32
	MinBenignActors       uint32
	MaxDilutionSpike      float32
	DisableVectorMerge    bool
	VectorMergeCosine     float32
	HalfLife              time.Duration
	IdleExpire            time.Duration
	DisableDecay          bool
	MergePolicy           StateMergePolicy
	SignalPolicy          StateSignalPolicy
	Model                 *StateClusterModel
	DisableDefaultModel   bool
	TrackWakeWithoutModel bool
	RawResolver           RawResolverFunc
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

func (a StateLiveAction) String() string {
	switch a {
	case StateActionNone:
		return "none"
	case StateActionAutoResolveBenign:
		return "auto_resolve_benign"
	case StateActionEscalateReview:
		return "escalate_review"
	case StateActionEscalateBlock:
		return "escalate_block"
	default:
		return "unknown"
	}
}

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
	WakeMask              uint8
}

// WokeView reports whether the inline model wake condition fired for view.
func (a StateLiveAssessment) WokeView(view ClusterViewKind) bool {
	return view <= ClusterViewCampaign && a.WakeMask&(1<<uint8(view)) != 0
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
	} else if a.Action == action && action >= StateActionEscalateReview &&
		family == StateThreatDistributedCampaign &&
		(a.ThreatFamily == StateThreatBlindProbe || a.ThreatFamily == StateThreatRareOutlierDiluted) {
		a.ThreatFamily = family
		a.TriggerView = view
		a.TriggerKey = key
	} else if a.Action == action && a.TriggerKey == 0 && action > StateActionNone {
		a.TriggerView = view
		a.TriggerKey = key
	}
	if a.ThreatFamily == StateThreatNone && family != StateThreatNone {
		a.ThreatFamily = family
	}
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
			// Guard legitimate bulk content/document authoring saves (long prose
			// or code bodies, clean 2xx outcomes, zero auth/4xx errors, zero
			// alerts) from being misclassified as sequential ID enumeration.
			bulkContentAuthoring := s.authFailCount == 0 && s.status4xxCount == 0 && s.alertCount == 0 &&
				s.moments.mean[DimSVecBizContentIO] >= 0.65 &&
				s.moments.mean[DimSVecActionMutability] >= 0.45 &&
				s.moments.mean[DimSVecFocusScalarPurity] < 0.45
			highAuthSessionChurn := s.maxSessionsOnIP >= sp.UntrustedIPChurnSessions && s.moments.mean[DimSVecBizAuthSensitive] >= 0.45
			if !bulkContentAuthoring && !highAuthSessionChurn {
				action := StateActionEscalateReview
				if s.authFailCount >= sp.SequentialIDBlockAuthFails || count >= sp.SequentialIDBlockMinObs {
					action = StateActionEscalateBlock
				}
				assess.addSignal(StateSignalSequentialIDOR, action, ClusterViewActor, key)
			}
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
