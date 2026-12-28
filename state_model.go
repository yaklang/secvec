// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"crypto/sha256"
	"errors"
)

// ==================== Stateful Secondary Analysis Model (104d) ====================

const (
	// DimStateModelActive is the number of populated active coordinates:
	// 96 ClusterVec dimensions plus three one-hot view coordinates.
	DimStateModelActive = 99
	// View one-hot coordinates immediately follow the 96 ClusterVec dims.
	DimStateModelViewActor      = 96
	DimStateModelViewRouteShape = 97
	DimStateModelViewCampaign   = 98
	// DimStateModelVec is rounded up to a multiple of eight (13 * 8) so
	// featureplan.Decode's strict width%8 validation accepts it unchanged.
	// Coordinates [99..103] are reserved alignment padding and stay zero.
	DimStateModelVec = 104
)

// StateThreatFamily identifies the Stage-2 threat attribution family.
type StateThreatFamily uint8

const (
	StateThreatNone                StateThreatFamily = iota
	StateThreatBlindProbe                            // 1: Slow interactive blind SQLi/XSS/CMDi/SSTI probing
	StateThreatSequentialIDOR                        // 2: Sequential/strided BOLA/IDOR resource enumeration
	StateThreatCredentialStuffing                    // 3: Auth brute-force / rotating token stuffing
	StateThreatReconScan                             // 4: Multi-route directory/asset scan & error storm
	StateThreatDistributedCampaign                   // 5: Cross-IP proxy-pool / botnet coordinated wave
	StateThreatAutomatedCadence                      // 6: Mechanical bot / jittered beacon / AI-agent loop
	StateThreatRareOutlierDiluted                    // 7: Rare route-shape outlier or benign-diluted trojan cluster
)

// NumStateThreatFamilies is the number of attribution heads.
const NumStateThreatFamilies = 7

func (f StateThreatFamily) String() string {
	switch f {
	case StateThreatNone:
		return "none"
	case StateThreatBlindProbe:
		return "blind_probe"
	case StateThreatSequentialIDOR:
		return "sequential_idor"
	case StateThreatCredentialStuffing:
		return "credential_stuffing"
	case StateThreatReconScan:
		return "recon_scan"
	case StateThreatDistributedCampaign:
		return "distributed_campaign"
	case StateThreatAutomatedCadence:
		return "automated_cadence"
	case StateThreatRareOutlierDiluted:
		return "rare_outlier_diluted"
	default:
		return "unknown"
	}
}

func (f StateThreatFamily) SignalFlag() StateAnomalyFlags {
	switch f {
	case StateThreatBlindProbe:
		return StateSignalBlindProbe
	case StateThreatSequentialIDOR:
		return StateSignalSequentialIDOR
	case StateThreatCredentialStuffing:
		return StateSignalCredentialStuffing
	case StateThreatReconScan:
		return StateSignalReconScan
	case StateThreatDistributedCampaign:
		return StateSignalDistributedCampaign
	case StateThreatAutomatedCadence:
		return StateSignalAutomatedCadence
	case StateThreatRareOutlierDiluted:
		return StateSignalRareRouteOutlier
	default:
		return StateSignalNone
	}
}

// StateModelVector is the 104d active + alignment-padded model input.
type StateModelVector [DimStateModelVec]float32

// BuildStateModelVector copies the 96d cluster feature vector, appends the
// matching one-hot view coordinate, and leaves reserved padding at zero.
func BuildStateModelVector(features *ClusterVec, view ClusterViewKind) StateModelVector {
	var vec StateModelVector
	if features != nil {
		copy(vec[:DimClusterVec], features[:])
	}
	switch view {
	case ClusterViewActor:
		vec[DimStateModelViewActor] = 1
	case ClusterViewRouteShape:
		vec[DimStateModelViewRouteShape] = 1
	case ClusterViewCampaign:
		vec[DimStateModelViewCampaign] = 1
	}
	return vec
}

// AllStateModelDimSpecs returns metadata for all 104 coordinates in index order.
func AllStateModelDimSpecs() [DimStateModelVec]ClusterDimSpec {
	base := AllClusterDimSpecs()
	var specs [DimStateModelVec]ClusterDimSpec
	for i := 0; i < DimClusterVec; i++ {
		specs[i] = base[i]
	}
	add := func(idx int, name, cn, group string, kind Interpretability, desc string) {
		specs[idx] = ClusterDimSpec{
			Index: idx, Name: name, CNName: cn, Group: group,
			Kind: kind, Monotonic: int8(ClusterMonotonicNone), Description: desc,
		}
	}
	add(DimStateModelViewActor, "state_view_actor", "Actor视图独热", "c_state_view", InterpGreyBox, "Actor 视图独热标识，无单调风险方向")
	add(DimStateModelViewRouteShape, "state_view_route_shape", "RouteShape视图独热", "c_state_view", InterpGreyBox, "RouteShape 视图独热标识，无单调风险方向")
	add(DimStateModelViewCampaign, "state_view_campaign", "Campaign视图独热", "c_state_view", InterpGreyBox, "Campaign 视图独热标识，无单调风险方向")
	for i := DimStateModelActive; i < DimStateModelVec; i++ {
		add(i, "state_reserved_pad_"+string(rune('0'+i-DimStateModelActive)),
			"对齐保留填充", "c_reserved_pad", InterpOpaque, "8 维对齐保留填充位，始终为 0")
	}
	return specs
}

// StateModelPrediction is the detached Stage-1/Stage-2 decision for one row.
type StateModelPrediction struct {
	Margin       float64
	Action       StateLiveAction
	TopFamily    StateThreatFamily
	FamilyMargin float64
	Signals      StateAnomalyFlags
}

// StateClusterModel bundles the Stage-1 abstaining forest and seven Stage-2
// threat-family attribution heads.
type StateClusterModel struct {
	main      *rankForest
	heads     [NumStateThreatFamilies]*rankForest
	cutBenign float64
	cutReview float64
	cutBlock  float64
	sha256    [32]byte
}

// DecodeStateClusterModel parses and verifies the outer SVHCLU01 frame and its
// eight inner forests (one main + seven family heads).
func DecodeStateClusterModel(data []byte) (*StateClusterModel, error) {
	const invalid = "secvec: invalid state cluster model"
	bundle, replicas := rankHeader(data, "SVHCLU01")
	if replicas != 1 {
		return nil, errors.New(invalid)
	}
	b := rankBundle(bundle)
	main := b.next("SVHCLM01", DimStateModelVec)
	if main == nil {
		return nil, errors.New(invalid)
	}
	model := &StateClusterModel{main: compileRankForest(main), sha256: sha256.Sum256(data)}
	model.cutBenign = main.weak
	model.cutReview = main.decision
	model.cutBlock = main.high
	for i := 0; i < NumStateThreatFamilies; i++ {
		head := b.next("SVHCLF01", DimStateModelVec)
		if head == nil {
			return nil, errors.New(invalid)
		}
		model.heads[i] = compileRankForest(head)
	}
	if len(b) != 0 {
		return nil, errors.New(invalid)
	}
	return model, nil
}

// SHA256 returns the digest of the serialized model frame this instance was
// decoded from, or the zero digest for a nil model.
func (m *StateClusterModel) SHA256() [32]byte {
	if m == nil {
		return [32]byte{}
	}
	return m.sha256
}

// Cuts returns the Stage-1 benign resolution, review and block thresholds.
func (m *StateClusterModel) Cuts() (cutBenign, cutReview, cutBlock float64) {
	if m == nil {
		return 0, 0, 0
	}
	return m.cutBenign, m.cutReview, m.cutBlock
}

// PredictVector scores one prebuilt 104d vector with zero heap allocations.
func (m *StateClusterModel) PredictVector(vec *StateModelVector, view ClusterViewKind, mayResolveBenign bool) StateModelPrediction {
	if m == nil || m.main == nil || vec == nil {
		return StateModelPrediction{}
	}
	// Stack-allocated ordered keys are encoded once and reused by all heads.
	var keys rankKeys
	keys.encode(vec[:])
	margin := m.main.score(vec[:], &keys)
	pred := StateModelPrediction{Margin: margin}
	switch {
	case margin >= m.cutBlock:
		pred.Action = StateActionEscalateBlock
	case margin >= m.cutReview:
		pred.Action = StateActionEscalateReview
	case margin <= m.cutBenign && mayResolveBenign && view == ClusterViewRouteShape:
		// Monotonic Layer-0 safety lock: only a calibrated RouteShape row
		// explicitly marked eligible may auto-resolve benign.
		pred.Action = StateActionAutoResolveBenign
	default:
		pred.Action = StateActionNone
	}
	if margin < m.cutReview {
		return pred
	}
	var margins [NumStateThreatFamilies]float64
	bestIdx, haveBest := 0, false
	for i := 0; i < NumStateThreatFamilies; i++ {
		if m.heads[i] == nil {
			continue
		}
		fm := m.heads[i].score(vec[:], &keys)
		margins[i] = fm
		if !haveBest || fm > margins[bestIdx] {
			bestIdx, haveBest = i, true
		}
	}
	if !haveBest {
		return pred
	}
	pred.TopFamily = StateThreatFamily(bestIdx + 1)
	pred.FamilyMargin = margins[bestIdx]
	pred.Signals = pred.TopFamily.SignalFlag()
	for i := 0; i < NumStateThreatFamilies; i++ {
		if i == bestIdx || m.heads[i] == nil {
			continue
		}
		if m.heads[i].decision > 0 && margins[i] >= m.heads[i].decision {
			pred.Signals |= StateThreatFamily(i + 1).SignalFlag()
		}
	}
	return pred
}

// Predict builds the active vector from 96d features and scores it without
// any heap allocation.
func (m *StateClusterModel) Predict(features *ClusterVec, view ClusterViewKind, mayResolveBenign bool) StateModelPrediction {
	var vec StateModelVector
	if features != nil {
		copy(vec[:DimClusterVec], features[:])
	}
	switch view {
	case ClusterViewActor:
		vec[DimStateModelViewActor] = 1
	case ClusterViewRouteShape:
		vec[DimStateModelViewRouteShape] = 1
	case ClusterViewCampaign:
		vec[DimStateModelViewCampaign] = 1
	}
	return m.PredictVector(&vec, view, mayResolveBenign)
}
