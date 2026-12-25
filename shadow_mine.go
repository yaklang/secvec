package secvec

import (
	"math"
	"sort"
	"strings"
)

// ShadowObservation represents a single bilateral HTTP observation recorded by a shadow WAF
// or edge observer (such as firebreak-edge) for offline disagreement and gray-zone mining.
type ShadowObservation struct {
	ID            string  `json:"id"`
	Source        string  `json:"source,omitempty"`
	RouteGroup    string  `json:"route_group,omitempty"`
	RawReq        string  `json:"raw_req"`
	RawResp       string  `json:"raw_resp,omitempty"`
	StatusCode    int     `json:"status_code,omitempty"`
	LatencyMs     float64 `json:"latency_ms,omitempty"`
	BaselineP99Ms float64 `json:"baseline_p99_ms,omitempty"`
	RuleHit       string  `json:"rule_hit,omitempty"`
	RuleLabel     string  `json:"rule_label,omitempty"`
}

// ShadowMineConfig controls sensitivity thresholds for mining false-negative evasions
// and recurring benign business hard-negative clusters from shadow HTTP traffic.
type ShadowMineConfig struct {
	MaxAttackProbForFN float32 // Maximum SecVec AttackProb to qualify as an under-scored FN when strong evidence fires (default 0.50)
	MinGrayProbForFP   float32 // Minimum SecVec AttackProb on clean 2xx traffic to enter hard-negative cluster mining (default 0.42)
	MinClusterFreq     int     // Minimum cluster support count to promote a recurring clean-2xx gray/FP cluster (default 3)
	MinClusterCosine   float32 // Minimum intra-cluster cosine similarity for benign template promotion (default 0.90)
	RTTSpikeFactor     float64 // Multiplier over BaselineP99Ms indicating abnormal time-blind delay (default 4.0)
	MinRTTSpikeMs      float64 // Absolute floor in milliseconds for time-blind RTT anomaly (default 2200)
}

// DefaultShadowMineConfig returns production defaults aligned with firebreak-edge telemetry.
func DefaultShadowMineConfig() ShadowMineConfig {
	return ShadowMineConfig{
		MaxAttackProbForFN: 0.50,
		MinGrayProbForFP:   0.42,
		MinClusterFreq:     3,
		MinClusterCosine:   0.90,
		RTTSpikeFactor:     4.0,
		MinRTTSpikeMs:      2200.0,
	}
}

// ShadowMinedKind categorizes why a shadow observation was harvested.
type ShadowMinedKind string

const (
	ShadowFNLeakEcho       ShadowMinedKind = "fn_backend_leak_or_echo"
	ShadowFNTimeBlind      ShadowMinedKind = "fn_time_blind_rtt_spike"
	ShadowFNRuleDisagree   ShadowMinedKind = "fn_rule_disagreement"
	ShadowFPHardNegCluster ShadowMinedKind = "fp_benign_business_cluster"
)

// ShadowMinedCandidate is an actionable payload candidate extracted from shadow disagreements.
type ShadowMinedCandidate struct {
	ID             string          `json:"id"`
	Kind           ShadowMinedKind `json:"kind"`
	Source         string          `json:"source"`
	RouteGroup     string          `json:"route_group,omitempty"`
	Location       ParamLocation   `json:"location"`
	ParamName      string          `json:"param_name,omitempty"`
	Payload        string          `json:"payload"`
	SuggestedLabel string          `json:"suggested_label"`
	IsHardNegative bool            `json:"is_hard_negative"`
	VerifiedZero   bool            `json:"verified_zero_prim,omitempty"`
	SecVecLabel    string          `json:"secvec_label"`
	SecVecAtkProb  float32         `json:"secvec_attack_prob"`
	SecVecTier     string          `json:"secvec_tier"`
	MaxPrim        float32         `json:"max_prim"`
	ClusterSize    int             `json:"cluster_size,omitempty"`
	ClusterSim     float32         `json:"cluster_sim,omitempty"`
	Evidence       string          `json:"evidence"`
}

// ShadowMineReport summarizes all FN evasions and benign hard-negative clusters mined from a batch.
type ShadowMineReport struct {
	TotalObservations int                    `json:"total_observations"`
	FNCandidates      []ShadowMinedCandidate `json:"fn_candidates"`
	HardNegCandidates []ShadowMinedCandidate `json:"hard_neg_candidates"`
}

func maxPayloadAttackPrim(v *PVec2x) float32 {
	var m float32
	for d := DimPrimSQLDML; d <= DimPrimPromptInj; d++ {
		if v[d] > m {
			m = v[d]
		}
	}
	for d := Dim2xSubSQLiUnionStack; d <= Dim2xFormatProtoAnomaly; d++ {
		if v[d] > m {
			m = v[d]
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v[d] > m {
			m = v[d]
		}
	}
	if v[DimReconScannerSignal] > m {
		m = v[DimReconScannerSignal]
	}
	if v[DimEvasionUnicodeSplit] > m {
		m = v[DimEvasionUnicodeSplit]
	}
	return m
}

func inferBenignAnchorForParam(v *PVec2x, loc ParamLocation) string {
	switch {
	case v[Dim2xSuppressMinifiedJS] >= 0.40 || v[Dim2xSuppressSourceCode] >= 0.40:
		return ClassBenignCodeJS
	case v[Dim2xSuppressArticleHTML] >= 0.45:
		return ClassBenignMarkupDoc
	case v[DimBenignConfigSysSignal] >= 0.50:
		return ClassBenignConfigLog
	case v[Dim2xSuppressCleanStruct] >= 0.88 && v[DimEscapeDensity] >= 0.65:
		return ClassBenignRegexRule
	case v[DimStructuredLike] >= 0.55 || loc == LocCookie:
		return ClassBenignStructured
	case v[DimURIPathLike] >= 0.55 || loc == LocPath:
		return ClassBenignURIPath
	case v[DimNaturalTextLike] >= 0.55:
		return ClassBenignNaturalText
	case v[DimB64JWTLike] >= 0.65:
		return ClassBenignTokenB64
	default:
		return ClassBenignStructured
	}
}

// MineShadowDisagreements analyzes bilateral HTTP shadow observations to extract:
//  1. FN Bypass Candidates: requests where SecVec AttackProb < cfg.MaxAttackProbForFN yet outbound
//     responses leaked SQL/stack traces (500), echoed command execution output, exhibited severe
//     time-blind RTT spikes, or triggered deterministic WAF/canary rules;
//  2. Benign Hard-Negative Clusters: T2/T3 high-noise alerts on clean 2xx responses that form
//     dense, coherent, recurring business parameter clusters under ClusterAndTag2x.
func MineShadowDisagreements(pm *Model, obs []ShadowObservation, cfg ShadowMineConfig) ShadowMineReport {
	if pm == nil {
		pm, _ = DefaultPayloadModel()
	}
	if cfg.MaxAttackProbForFN <= 0 {
		cfg.MaxAttackProbForFN = 0.50
	}
	if cfg.MinGrayProbForFP <= 0 {
		cfg.MinGrayProbForFP = 0.42
	}
	if cfg.MinClusterFreq <= 0 {
		cfg.MinClusterFreq = 3
	}
	if cfg.MinClusterCosine <= 0 {
		cfg.MinClusterCosine = 0.90
	}
	if cfg.RTTSpikeFactor <= 1.0 {
		cfg.RTTSpikeFactor = 4.0
	}
	if cfg.MinRTTSpikeMs <= 0 {
		cfg.MinRTTSpikeMs = 2200.0
	}

	rep := ShadowMineReport{TotalObservations: len(obs)}
	if pm == nil || len(obs) == 0 {
		return rep
	}

	type grayItem struct {
		obsIdx   int
		param    ParamSlot
		payloadV PVec2x
		pred     Prediction
		maxPrim  float32
	}
	var grayPool []grayItem
	seenFN := make(map[string]bool)

	for oi := range obs {
		o := &obs[oi]
		if strings.TrimSpace(o.RawReq) == "" {
			continue
		}
		fd := DissectHTTP([]byte(o.RawReq), []byte(o.RawResp), FlowMeta{LatencyMs: o.LatencyMs})
		status := fd.StatusCode
		if status == 0 {
			status = o.StatusCode
		}
		fv := &fd.Vec2x

		hasStackSQL := fv[Dim2xHTTPLeakStackSQL] >= 0.45
		hasCmdEcho := fv[Dim2xHTTPEchoCmd] >= 0.45
		hasSecretLeak := fv[Dim2xHTTPLeakSecret] >= 0.45

		baseP99 := o.BaselineP99Ms
		if baseP99 <= 0 {
			baseP99 = 120.0
		}
		rttThresh := math.Max(cfg.MinRTTSpikeMs, baseP99*cfg.RTTSpikeFactor)
		isRTTSpike := o.LatencyMs >= rttThresh

		// Pick the most anomalous parameter in the request (by AttackProb, breaking ties by structural complexity)
		bestIdx := -1
		var bestPred Prediction
		var bestPV PVec2x
		var bestScore float32 = -1
		for pi := range fd.Params {
			val := strings.TrimSpace(fd.Params[pi].Value)
			if len(val) < 4 {
				continue
			}
			pv := EmbedPayload2xString(val)
			pr := pm.PredictFast2x(pv)
			sc := pr.AttackProb + 0.25*pv[DimSymbolDensity] + 0.20*pv[DimQuoteImbalance] + 0.20*pv[DimURLEncodeDensity]
			if sc > bestScore {
				bestScore = sc
				bestIdx = pi
				bestPred = pr
				bestPV = pv
			}

			// Collect clean 2xx/304 T2/T3 gray/FP candidates for cluster-verified hard-negative mining
			isClean2xx := (status >= 200 && status < 305) && !hasStackSQL && !hasCmdEcho && !hasSecretLeak && o.RuleHit == ""
			if isClean2xx && (pr.IsAttack || pr.AttackProb >= cfg.MinGrayProbForFP) {
				mp := maxPayloadAttackPrim(&pv)
				// Anti-poisoning guard: never auto-promote unambiguous multi-primitive RCE/JNDI/XXE as benign
				if pv[Dim2xMultiPrimConfirm] < 0.72 && pv[Dim2xSubJNDILookup] < 0.50 && pv[DimPrimXXEEntity] < 0.50 && pv[DimPrimWebShellCode] < 0.65 {
					grayPool = append(grayPool, grayItem{
						obsIdx:   oi,
						param:    fd.Params[pi],
						payloadV: pv,
						pred:     pr,
						maxPrim:  mp,
					})
				}
			}
		}

		if bestIdx < 0 {
			continue
		}
		bestParam := fd.Params[bestIdx]
		val := strings.TrimSpace(bestParam.Value)
		if seenFN[val] {
			continue
		}

		// Check Type-A FN mining conditions when SecVec under-scored the request
		if !bestPred.IsAttack || bestPred.AttackProb < cfg.MaxAttackProbForFN {
			mp := maxPayloadAttackPrim(&bestPV)
			var kind ShadowMinedKind
			var sugLabel, evidence string

			switch {
			case hasCmdEcho:
				kind = ShadowFNLeakEcho
				sugLabel = ClassCMDi
				evidence = "200 response echoed OS command execution output while SecVec AttackProb remained low"
			case hasStackSQL && status >= 500:
				kind = ShadowFNLeakEcho
				sugLabel = ClassSQLi
				if bestPV[DimPrimTemplateExpr] >= 0.25 {
					sugLabel = ClassSSTI
				} else if bestPV[DimPrimDeserMagic] >= 0.25 {
					sugLabel = ClassDeserialization
				}
				evidence = "5xx response leaked SQL/exception stack trace on anomalous input"
			case hasSecretLeak:
				kind = ShadowFNLeakEcho
				sugLabel = ClassPathTraversal
				evidence = "response leaked secret/credential material on under-scored path/parameter"
			case o.RuleHit != "":
				kind = ShadowFNRuleDisagree
				sugLabel = o.RuleLabel
				if LookupClassMeta(sugLabel).Name == "" {
					sugLabel = ClassSQLi
				}
				evidence = "deterministic WAF/canary rule triggered: " + o.RuleHit
			case isRTTSpike && (bestPV[DimQuoteImbalance] >= 0.20 || bestPV[DimSymbolDensity] >= 0.12 || bestPV[DimURLEncodeDensity] >= 0.15):
				kind = ShadowFNTimeBlind
				sugLabel = ClassSQLi
				if bestPV[DimPrimCmdShellMeta] > bestPV[DimPrimSQLFunc] && bestPV[DimPrimCmdShellMeta] >= 0.20 {
					sugLabel = ClassCMDi
				}
				evidence = "severe time-blind RTT spike coupled with non-scalar syntax"
			}

			if kind != "" {
				seenFN[val] = true
				src := o.Source
				if src == "" {
					src = "shadow_fn:" + string(kind)
				}
				rep.FNCandidates = append(rep.FNCandidates, ShadowMinedCandidate{
					ID:             o.ID,
					Kind:           kind,
					Source:         src,
					RouteGroup:     o.RouteGroup,
					Location:       bestParam.Location,
					ParamName:      bestParam.Name,
					Payload:        val,
					SuggestedLabel: sugLabel,
					IsHardNegative: false,
					VerifiedZero:   mp < 0.35 && (o.RuleHit != "" || hasCmdEcho || hasStackSQL),
					SecVecLabel:    bestPred.Label,
					SecVecAtkProb:  bestPred.AttackProb,
					SecVecTier:     bestPred.TriageTier(),
					MaxPrim:        mp,
					Evidence:       evidence,
				})
			}
		}
	}

	// Cluster Type-B gray/FP candidates on clean 2xx responses to verify recurring business templates
	if len(grayPool) >= cfg.MinClusterFreq {
		vecs := make([]PVec2x, len(grayPool))
		for i := range grayPool {
			vecs[i] = grayPool[i].payloadV
		}
		cCfg := DefaultClusterConfig(SpacePayload)
		cCfg.InputDim = DimPVec2x
		cCfg.SimilarityThreshold = cfg.MinClusterCosine
		cRep := ClusterAndTag2x(vecs, pm, cCfg)

		seenHN := make(map[string]bool)
		for ci := range cRep.Clusters {
			cl := &cRep.Clusters[ci]
			if cl.Size < cfg.MinClusterFreq || cl.Cohesion < cfg.MinClusterCosine {
				continue
			}
			// Emit medoids and distinct members from coherent recurring business clusters
			indices := append([]int(nil), cl.MedoidIndices...)
			for _, mIdx := range cl.MemberIndices {
				indices = append(indices, mIdx)
			}
			for _, idx := range indices {
				if idx < 0 || idx >= len(grayPool) {
					continue
				}
				gi := &grayPool[idx]
				val := strings.TrimSpace(gi.param.Value)
				if seenHN[val] {
					continue
				}
				seenHN[val] = true
				o := &obs[gi.obsIdx]
				src := o.Source
				if src == "" {
					src = "shadow_hn_cluster"
				}
				rep.HardNegCandidates = append(rep.HardNegCandidates, ShadowMinedCandidate{
					ID:             o.ID,
					Kind:           ShadowFPHardNegCluster,
					Source:         src,
					RouteGroup:     o.RouteGroup,
					Location:       gi.param.Location,
					ParamName:      gi.param.Name,
					Payload:        val,
					SuggestedLabel: inferBenignAnchorForParam(&gi.payloadV, gi.param.Location),
					IsHardNegative: true,
					SecVecLabel:    gi.pred.Label,
					SecVecAtkProb:  gi.pred.AttackProb,
					SecVecTier:     gi.pred.TriageTier(),
					MaxPrim:        gi.maxPrim,
					ClusterSize:    cl.Size,
					ClusterSim:     cl.Cohesion,
					Evidence:       "recurring clean-2xx business parameter cluster verified via 128d cosine coherence",
				})
			}
		}
		sort.Slice(rep.HardNegCandidates, func(i, j int) bool {
			if rep.HardNegCandidates[i].ClusterSize != rep.HardNegCandidates[j].ClusterSize {
				return rep.HardNegCandidates[i].ClusterSize > rep.HardNegCandidates[j].ClusterSize
			}
			return rep.HardNegCandidates[i].SecVecAtkProb > rep.HardNegCandidates[j].SecVecAtkProb
		})
	}

	return rep
}
