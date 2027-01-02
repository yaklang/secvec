// Package triage implements SecVec's offline morpheme diagnostics, root-cause
// clustering, minimal-diff contrastive retrieval, 5-way feature separability
// analysis, 3-axis boundary/incompleteness profiling, and incremental replay &
// regression verification engine.
//
// Zero-overhead invariant: this package is strictly an offline R&D and agentic
// diagnostic layer. It introduces ZERO online hot-path allocations or latency
// and preserves 100% binary and semantic compatibility with existing .svmodel files.
package triage

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

// TriageStep identifies the deterministic 4-step engineering governance bucket
// defined in docs/MORPHEME_FP_FN_TRIAGE_METHODOLOGY.md.
type TriageStep string

const (
	Step1AlignedNoAction              TriageStep = "STEP_1_ALIGNED_NO_ACTION"
	Step2ExtendMorphemeReduction      TriageStep = "STEP_2_EXTEND_MORPHEME_REDUCTION"
	Step3CalibrateOrTrainModel        TriageStep = "STEP_3_CALIBRATE_OR_TRAIN_MODEL"
	Step4RequireURLHTTPContextAbstain TriageStep = "STEP_4_REQUIRE_URL_HTTP_CONTEXT_OR_ABSTAIN"
)

// RootCauseCategory provides 5-way orthogonal root-cause attribution (Direction 4)
// so developers never confuse lexical blindness, structural reduction errors,
// vector projection dilution/suppression, model decision bias, and missing business context.
type RootCauseCategory string

const (
	RCAlignedNoFault           RootCauseCategory = "RC_ALIGNED_NO_FAULT"
	RCLexicalAtomGap           RootCauseCategory = "RC_LEXICAL_ATOM_GAP"           // 语素表达不足 (Layer 1/2: encoding/homoglyph/boundary split missed)
	RCStructuralReductionError RootCauseCategory = "RC_STRUCTURAL_REDUCTION_ERROR" // 结构归约错误 (Layer 3/4/5: composite/partial-AST/quote closure error)
	RCFeatureProjectionLoss    RootCauseCategory = "RC_FEATURE_PROJECTION_LOSS"    // 特征投影损失 (Layer 7: long-text dilution, suppressor damping, bucket collision)
	RCModelClassificationBias  RootCauseCategory = "RC_MODEL_CLASSIFICATION_BIAS"  // 模型分类偏差 (Separable in vector space, classifier/gate threshold erred)
	RCMissingBusinessContext   RootCauseCategory = "RC_MISSING_BUSINESS_CONTEXT"   // 缺失业务上下文 (Bare scalar/clean path/policy text requiring HTTP route/session)
)

func (c RootCauseCategory) CNLabel() string {
	switch c {
	case RCAlignedNoFault:
		return "判定一致无偏差"
	case RCLexicalAtomGap:
		return "语素与边界表达不足"
	case RCStructuralReductionError:
		return "语法与局部AST归约错误"
	case RCFeatureProjectionLoss:
		return "特征投影稀释或抑制冲突"
	case RCModelClassificationBias:
		return "模型分类或裁决门槛偏差"
	case RCMissingBusinessContext:
		return "缺失HTTP/业务上下文"
	default:
		return string(c)
	}
}

// PipelineStageID enumerates the 8 end-to-end semantic stages from raw bytes to WAF verdict (Direction 1).
type PipelineStageID string

const (
	StageS0FramingContext      PipelineStageID = "S0_InputFramingContext"
	StageS1LexicalAtoms        PipelineStageID = "S1_LexicalAtoms"
	StageS2BoundaryEvidence    PipelineStageID = "S2_BoundaryEvidence"
	StageS3CompositeReduction  PipelineStageID = "S3_CompositeReduction"
	StageS4PartialASTSemantics PipelineStageID = "S4_PartialASTSemantics"
	StageS5FeatureProjection   PipelineStageID = "S5_FeatureProjection"
	StageS6ModelClassification PipelineStageID = "S6_ModelClassification"
	StageS7DecisionPolicy      PipelineStageID = "S7_DecisionPolicy"
)

// StageTrace captures observability state for one stage in the 8-stage trace.
type StageTrace struct {
	Index        int             `json:"index"`
	Stage        PipelineStageID `json:"stage"`
	Status       string          `json:"status"` // OK, DIVERGED, DEGRADED, CONTEXT_AMBIGUOUS
	Summary      string          `json:"summary"`
	Observations []string        `json:"observations,omitempty"`
	Anomalies    []string        `json:"anomalies,omitempty"`
}

// DivergencePoint pinpoints the earliest stage where semantic representation diverged from ground truth.
type DivergencePoint struct {
	Stage          PipelineStageID   `json:"stage"`
	StageIndex     int               `json:"stage_index"`
	Category       RootCauseCategory `json:"category"`
	CategoryCN     string            `json:"category_cn"`
	MechanismTag   string            `json:"mechanism_tag"`
	Reason         string            `json:"reason"`
	TargetLayer    string            `json:"target_layer"`
	SuggestedFiles []string          `json:"suggested_files,omitempty"`
}

// CaseInput describes one diagnostic or batch evaluation item.
type CaseInput struct {
	ID             string `json:"id,omitempty"`
	Mode           string `json:"mode,omitempty"`            // payload, query, form, json, http
	Expected       string `json:"expected,omitempty"`        // attack, benign, or "" (exploratory)
	ExpectedFamily string `json:"expected_family,omitempty"` // optional CWE/SecVec class (e.g. AtkSQLi, AtkCMDi)
	Track          string `json:"track,omitempty"`           // optional dataset/track tag
	Input          string `json:"input"`
	Contrast       string `json:"contrast,omitempty"` // optional manual minimal-edit opposite-class string
}

// AtomDump serializes a Layer-1 Lexical Atom with raw span and script/encoding flags.
type AtomDump struct {
	Index     int    `json:"index"`
	Kind      string `json:"kind"`
	Family    string `json:"family"`
	RawSpan   [2]int `json:"raw_span"`
	Excerpt   string `json:"excerpt"`
	Decoded   bool   `json:"decoded,omitempty"`
	Fullwidth bool   `json:"fullwidth,omitempty"`
	MixedScrp bool   `json:"mixed_script_token,omitempty"`
	CJKProse  bool   `json:"cjk_prose,omitempty"`
	UnclosedQ bool   `json:"unclosed_quote,omitempty"`
	Repeated  bool   `json:"repeated_sym,omitempty"`
	ExactByte bool   `json:"exact_byte_verified,omitempty"`
}

// BoundaryDump serializes a Layer-2 first-class BoundaryEvidence item.
type BoundaryDump struct {
	Index       int      `json:"index"`
	RawSpan     [2]int   `json:"raw_span"`
	Strength    string   `json:"strength"`
	Kinds       []string `json:"kinds"`
	LowConf     bool     `json:"low_confidence,omitempty"`
	Decoded     bool     `json:"decoded,omitempty"`
	HardBarrier bool     `json:"hard_barrier,omitempty"`
}

// CompositeDump serializes a Layer-3/4/5 reduced CompositeAtom.
type CompositeDump struct {
	Kind      string `json:"kind"`
	Fragment  string `json:"fragment"`
	Truth     string `json:"truth"`
	ValRel    string `json:"val_rel"`
	RawSpan   [2]int `json:"raw_span"`
	Excerpt   string `json:"excerpt"`
	Depth     uint8  `json:"depth"`
	LowConf   bool   `json:"has_low_conf_boundary,omitempty"`
	LeftOpen  bool   `json:"left_external_open,omitempty"`
	RightOpen bool   `json:"right_external_open,omitempty"`
	InFence   bool   `json:"inside_doc_fence,omitempty"`
	Decoded   bool   `json:"from_decoded_view,omitempty"`
}

// IslandDump serializes a Layer-4 Streaming Partial-AST GrammarIsland.
type IslandDump struct {
	PrimaryComp string   `json:"primary_comp"`
	Fragments   []string `json:"fragments"`
	Truth       string   `json:"truth"`
	RawSpan     [2]int   `json:"raw_span"`
	Excerpt     string   `json:"excerpt"`
	AtomCount   uint16   `json:"atom_count"`
	CompCount   uint16   `json:"comp_count"`
	MaxDepth    uint8    `json:"max_depth"`
	Salience    float32  `json:"salience"`
}

// MinirehsSyntaxSummary exposes minirehs/ragel streaming syntax track observations.
type MinirehsSyntaxSummary struct {
	Observed        bool     `json:"observed"`
	PrimaryTrack    string   `json:"primary_track,omitempty"`
	ActiveLanguages []string `json:"active_languages,omitempty"`
	Limited         bool     `json:"limited,omitempty"`
	FieldHypothesis bool     `json:"field_hypothesis,omitempty"`
	DominantChain   string   `json:"dominant_chain,omitempty"`
	EvidenceSpan    [2]int   `json:"evidence_span,omitempty"`
	DecodedEvidence bool     `json:"decoded_evidence,omitempty"`
}

// FeatureActivation names a single non-zero white-box vector coordinate.
type FeatureActivation struct {
	Space string  `json:"space"` // Semantic128 or PVec2x
	Dim   int     `json:"dim"`
	Name  string  `json:"name"`
	Value float32 `json:"value"`
}

// FeatureDelta contrasts one coordinate between target input and a counterpart sample.
type FeatureDelta struct {
	Space       string  `json:"space"`
	Dim         int     `json:"dim"`
	Name        string  `json:"name"`
	InputVal    float32 `json:"input_val"`
	ContrastVal float32 `json:"contrast_val"`
	AbsDiff     float32 `json:"abs_diff"`
	Role        string  `json:"role,omitempty"` // separating, missing, conflicting, non_discriminative
}

// CorpusMatch represents a retrieved minimal-diff positive or negative sample from the authorized corpus.
type CorpusMatch struct {
	ID             string  `json:"id"`
	Label          string  `json:"label"`
	IsAttack       bool    `json:"is_attack"`
	GroupKey       string  `json:"group_key"`
	Excerpt        string  `json:"excerpt"`
	AtomRibbon     string  `json:"atom_ribbon"`
	HybridSim      float64 `json:"hybrid_similarity"`
	Semantic128Cos float64 `json:"semantic128_cosine_sim"`
	PVec2xCos      float64 `json:"pvec2x_cosine_sim"`
	TokenEditSim   float64 `json:"token_edit_similarity"`
}

// ContrastDiagnosis holds both manual and auto-retrieved minimal-diff contrastive explanations (Direction 3).
type ContrastDiagnosis struct {
	Source                    string         `json:"source"` // manual or auto_authorized_corpus
	ContrastExcerpt           string         `json:"contrast_excerpt"`
	ContrastAtomRibbon        string         `json:"contrast_atom_ribbon,omitempty"`
	InputAtomRibbon           string         `json:"input_atom_ribbon,omitempty"`
	LegacyPVec2xCosineSim     float64        `json:"legacy_pvec2x_cosine_sim"`
	Semantic64CosineSim       float64        `json:"semantic64_cosine_sim"`
	Semantic128CosineSim      float64        `json:"semantic128_cosine_sim"`
	SeparableInPVec2x         bool           `json:"separable_in_pvec2x"`
	SeparableInSemantic128    bool           `json:"separable_in_semantic128"`
	NearestOpposite           *CorpusMatch   `json:"nearest_opposite,omitempty"`
	NearestSameClass          *CorpusMatch   `json:"nearest_same_class,omitempty"`
	OppositeDensityWithin090  int            `json:"opposite_neighbors_within_cos_090"`
	TopSeparatingCoords       []FeatureDelta `json:"top_separating_coords,omitempty"`
	MissingFeatures           []FeatureDelta `json:"missing_features,omitempty"`            // Active in NearestSameClass, absent in input
	ConflictingFeatures       []FeatureDelta `json:"conflicting_features,omitempty"`        // Active in input pushing toward wrong verdict
	NonDiscriminativeFeatures []FeatureDelta `json:"non_discriminative_features,omitempty"` // Active in both input and NearestOpposite
}

// CompletenessProfile independently quantifies analysis completeness, evidence completeness,
// and decision confidence (Direction 5).
type CompletenessProfile struct {
	AnalysisCompleteness float64            `json:"analysis_completeness"` // [0,1]: resource budget, full byte scan, zero overflow/truncation
	EvidenceCompleteness float64            `json:"evidence_completeness"` // [0,1]: syntactic closure, continuity, proven wire span, field isolation
	DecisionConfidence   float64            `json:"decision_confidence"`   // [0,1]: calibrated model margin bounded by analysis completeness
	HasResourceOverflow  bool               `json:"has_resource_overflow"`
	IsTruncated          bool               `json:"is_truncated"`
	HasDiscontinuity     bool               `json:"has_discontinuity"`
	HasDecodeDelta       bool               `json:"has_decode_delta"`
	HTTPFieldsIsolated   int                `json:"http_fields_isolated,omitempty"`
	CrossFieldLeakage    bool               `json:"cross_field_leakage"`
	BudgetUtilization    map[string]float64 `json:"budget_utilization"`
	Diagnostics          []string           `json:"diagnostics,omitempty"`
}

// TierStepVerdict records how one progressive ablation tier (B0..B6) judges the sample.
type TierStepVerdict struct {
	Tier              string  `json:"tier"`
	HasSecuritySignal bool    `json:"has_security_signal"`
	ModelAttack       bool    `json:"model_attack"`
	Alert             bool    `json:"alert"`
	Review            bool    `json:"review"`
	ShadowWouldBlock  bool    `json:"shadow_would_block"`
	SimulatedWAFBlock bool    `json:"simulated_waf_block"`
	Incomplete        bool    `json:"incomplete"`
	Family            string  `json:"family,omitempty"`
	Basis             string  `json:"basis"`
	RiskScore         float64 `json:"risk_score"`
}

// ModelContributionSummary explains both baseline PVec2x model drivers and sidecar linear log-odds contributions.
type ModelContributionSummary struct {
	BaselineTopClass       string                             `json:"baseline_top_class"`
	BaselineIsAttack       bool                               `json:"baseline_is_attack"`
	BaselineConfidence     float32                            `json:"baseline_confidence"`
	BaselineCredibility    float32                            `json:"baseline_credibility"`
	BaselineTier           string                             `json:"baseline_triage_tier"`
	BaselineAttackProb     float32                            `json:"baseline_attack_prob"`
	BaselineProtoSim       float32                            `json:"baseline_proto_similarity"`
	BaselineIsOOD          bool                               `json:"baseline_is_ood"`
	BaselineTopDrivers     []FeatureActivation                `json:"baseline_top_drivers,omitempty"`
	PVec2xPrimitivePeak    float32                            `json:"pvec2x_primitive_peak"`
	PVec2xSuppressorPeak   float32                            `json:"pvec2x_suppressor_peak"`
	SuppressorConflict     bool                               `json:"pvec2x_suppressor_conflict"`
	SidecarTopClass        string                             `json:"sidecar_top_class,omitempty"`
	SidecarIsAttack        bool                               `json:"sidecar_is_attack"`
	SidecarAttackProb      float64                            `json:"sidecar_attack_prob"`
	SidecarCentroidCos     float64                            `json:"sidecar_centroid_cos"`
	TopAttackPushingCoords []secvec.SidecarFeatureAttribution `json:"top_attack_pushing_coords,omitempty"`
	TopBenignPullingCoords []secvec.SidecarFeatureAttribution `json:"top_benign_pulling_coords,omitempty"`
	TierLadder             []TierStepVerdict                  `json:"tier_ladder,omitempty"`
	FirstResolvingTier     string                             `json:"first_resolving_tier,omitempty"`
}

// BaselineVerdict captures SecVec B0 baseline detector verdict.
type BaselineVerdict struct {
	ShadowAction     string `json:"shadow_action,omitempty"`
	ShadowIncomplete bool   `json:"shadow_incomplete,omitempty"`

	Alert          bool    `json:"alert"`
	Review         bool    `json:"review"`
	Incomplete     bool    `json:"incomplete"`
	Risk           float32 `json:"risk"`
	Family         string  `json:"family,omitempty"`
	Source         string  `json:"source,omitempty"`
	PredictedClass string  `json:"predicted_class"`
	ModelIsAttack  bool    `json:"model_is_attack"`
	Confidence     float32 `json:"confidence"`
	HTTPFields     int     `json:"http_fields,omitempty"`
	HTTPMethod     string  `json:"http_method,omitempty"`
	HTTPPath       string  `json:"http_path,omitempty"`
}

// FieldCoordinates identifies the single value used for an HTTP explanation.
// WireSpan is absent for a proxy or a non-contiguous transformation.
type FieldCoordinates struct {
	Execution  *secvec.FieldExecution `json:"execution,omitempty"`
	Index      int                    `json:"index"`
	Location   string                 `json:"location"`
	WireSpan   *[2]int                `json:"wire_span,omitempty"`
	Attributed bool                   `json:"attributed"`
}

// MorphemeSummary summarizes all streaming morpheme kernel observations.
type MorphemeSummary struct {
	Field             *FieldCoordinates     `json:"field,omitempty"`
	OverflowFields    int                   `json:"overflow_fields,omitempty"`
	Mode              string                `json:"mode"`
	DerivedChanged    bool                  `json:"derived_changed"`
	StatusIncomplete  bool                  `json:"status_incomplete"`
	HasOverflow       bool                  `json:"has_overflow"`
	BytesScanned      uint32                `json:"bytes_scanned"`
	AtomsEmitted      uint32                `json:"atoms_emitted"`
	BoundariesEmitted uint32                `json:"boundaries_emitted"`
	CompositesReduced uint32                `json:"composites_reduced"`
	IslandsFormed     uint32                `json:"islands_formed"`
	RelationsProven   uint32                `json:"relations_proven"`
	DominantLanguage  string                `json:"dominant_language"`
	LanguageAmbiguity float32               `json:"language_ambiguity"`
	LanguageConflict  float32               `json:"language_conflict"`
	ActiveFragments   []string              `json:"active_fragments"`
	AtomRibbon        string                `json:"atom_ribbon"`
	Atoms             []AtomDump            `json:"atoms"`
	NotableBoundaries []BoundaryDump        `json:"notable_boundaries,omitempty"`
	Composites        []CompositeDump       `json:"composites,omitempty"`
	Islands           []IslandDump          `json:"islands,omitempty"`
	MinirehsSyntax    MinirehsSyntaxSummary `json:"minirehs_syntax"`
	TopSemanticCoords []FeatureActivation   `json:"top_semantic128_coords"`
	TopPVec2xCoords   []FeatureActivation   `json:"top_pvec2x_coords,omitempty"`
}

// TriageRecommendation states the deterministic root-cause diagnosis and remediation prescription.
type TriageRecommendation struct {
	CalibrationEvidence string `json:"calibration_evidence,omitempty"`

	OutcomeType        string            `json:"outcome_type"` // PASS, FN, FP, REVIEW, EXPLORATORY
	Step               TriageStep        `json:"step"`
	Category           RootCauseCategory `json:"category"`
	CategoryCN         string            `json:"category_cn"`
	MechanismTag       string            `json:"mechanism_tag"`
	EarliestDivergence DivergencePoint   `json:"earliest_divergence"`
	Summary            string            `json:"summary"`
	RootCauses         []string          `json:"root_causes"`
	NextActions        []string          `json:"next_actions"`
	VerificationSteps  []string          `json:"verification_steps,omitempty"`
	Guardrails         []string          `json:"guardrails"`
}

// TriageReport is the complete single-sample full-chain diagnostic output.
type TriageReport struct {
	ID                 string                   `json:"id,omitempty"`
	Track              string                   `json:"track,omitempty"`
	Expected           string                   `json:"expected,omitempty"`
	ExpectedFamily     string                   `json:"expected_family,omitempty"`
	InputExcerpt       string                   `json:"input_excerpt"`
	InputLength        int                      `json:"input_length"`
	Baseline           BaselineVerdict          `json:"baseline_b0"`
	Morpheme           MorphemeSummary          `json:"morpheme_xray"`
	StageTraces        []StageTrace             `json:"stage_traces"`
	Completeness       CompletenessProfile      `json:"completeness_profile"`
	ModelContributions ModelContributionSummary `json:"model_contributions"`
	Contrast           *ContrastDiagnosis       `json:"contrast_analysis,omitempty"`
	Recommendation     TriageRecommendation     `json:"recommendation"`

	// Internal vectors retained in memory for O(1) batch clustering (omitted from JSON bloat)
	SemVec  morpheme.Semantic128 `json:"-"`
	PVec2x  secvec.PVec2x        `json:"-"`
	RawByte []byte               `json:"-"`
}

// RootCauseCluster represents an automatically discovered cross-family FP/FN root-cause cluster
// ranked by ROI, coverage leverage, regression risk, and implementation cost (Directions 2 & 6).
type RootCauseCluster struct {
	ClusterID              string            `json:"cluster_id"`
	Rank                   int               `json:"rank"`
	OutcomeType            string            `json:"outcome_type"` // FN or FP
	Category               RootCauseCategory `json:"category"`
	CategoryCN             string            `json:"category_cn"`
	Step                   TriageStep        `json:"step"`
	DivergenceStage        PipelineStageID   `json:"divergence_stage"`
	MechanismTag           string            `json:"mechanism_tag"`
	MemberCount            int               `json:"member_count"`
	ShareOfErrorsPct       float64           `json:"share_of_errors_pct"`
	AttackFamilies         []string          `json:"attack_families"`
	CrossFamilyCount       int               `json:"cross_family_count"`
	Modes                  []string          `json:"modes"`
	MedoidID               string            `json:"medoid_id"`
	MedoidExcerpt          string            `json:"medoid_excerpt"`
	MedoidAtomRibbon       string            `json:"medoid_atom_ribbon"`
	ShortestWitnessID      string            `json:"shortest_witness_id"`
	ShortestWitnessExcerpt string            `json:"shortest_witness_excerpt"`
	MeanIntraClusterSim    float64           `json:"mean_intra_cluster_sim"`
	NearestOppositeCosSim  float64           `json:"nearest_opposite_cos_sim"`
	OppositeCollisionCount int               `json:"opposite_neighbors_within_090"`
	AlreadyFixedByTier     map[string]int    `json:"already_fixed_by_tier,omitempty"`
	EstimatedMaxGainCases  int               `json:"estimated_max_gain_cases"`
	RegressionRiskScore    float64           `json:"regression_risk_score"` // [0, 1]
	RegressionRiskLevel    string            `json:"regression_risk_level"` // LOW, MEDIUM, HIGH
	ImplementationCost     string            `json:"implementation_cost"`   // LOW, MEDIUM, HIGH
	PriorityScore          float64           `json:"priority_score"`
	TargetLayer            string            `json:"target_layer"`
	SuggestedFiles         []string          `json:"suggested_files,omitempty"`
	WhyItHappened          string            `json:"why_it_happened"`
	RecommendedFix         string            `json:"recommended_fix"`
	VerificationRecipe     []string          `json:"verification_recipe"`
	SampleMemberIDs        []string          `json:"sample_member_ids"`
}

// TierWaterfallRow tracks cumulative error resolution across progressive tiers B0..B6 on a batch.
type TierWaterfallRow struct {
	Tier             string  `json:"tier"`
	RemainingFN      int     `json:"remaining_fn"`
	RemainingFP      int     `json:"remaining_fp"`
	ResolvedFNVsB0   int     `json:"resolved_fn_vs_b0"`
	EliminatedFPVsB0 int     `json:"eliminated_fp_vs_b0"`
	RegressedFNVsB0  int     `json:"regressed_fn_vs_b0"`
	RegressedFPVsB0  int     `json:"regressed_fp_vs_b0"`
	RecallPct        float64 `json:"recall_pct"`
	FPRPct           float64 `json:"fpr_pct"`
}

// BatchDiagnosisReport aggregates full-batch diagnosis, root-cause clustering, and prioritized ROI plan.
type BatchDiagnosisReport struct {
	TotalCases          int                       `json:"total_cases"`
	PassCount           int                       `json:"pass_count"`
	TotalErrors         int                       `json:"total_errors"`
	FNCount             int                       `json:"fn_count"`
	FPCount             int                       `json:"fp_count"`
	ClusterCount        int                       `json:"cluster_count"`
	CompressionRatio    float64                   `json:"compression_ratio"`     // TotalErrors / ClusterCount
	ClusterReductionPct float64                   `json:"cluster_reduction_pct"` // (1 - ClusterCount/TotalErrors) * 100
	CrossFamilyClusters int                       `json:"cross_family_clusters"`
	Top3ClusterCoverage float64                   `json:"top3_cluster_coverage_pct"`
	Top5ClusterCoverage float64                   `json:"top5_cluster_coverage_pct"`
	ByOutcome           map[string]int            `json:"by_outcome"`
	ByStep              map[TriageStep]int        `json:"by_step"`
	ByCategory          map[RootCauseCategory]int `json:"by_category"`
	ByDivergenceStage   map[PipelineStageID]int   `json:"by_divergence_stage"`
	AblationWaterfall   []TierWaterfallRow        `json:"ablation_waterfall,omitempty"`
	PrioritizedClusters []RootCauseCluster        `json:"prioritized_clusters,omitempty"`
	ElapsedMs           float64                   `json:"elapsed_ms"`
	PerSampleUs         float64                   `json:"per_sample_us"`
	Reports             []TriageReport            `json:"reports,omitempty"`
}

// SnapshotRecord records a deterministic per-sample decision for historical regression checks (Direction 6).
type SnapshotRecord struct {
	InputDigest       string  `json:"input_sha256"`
	EvaluationError   string  `json:"evaluation_error,omitempty"`
	ID                string  `json:"id"`
	Mode              string  `json:"mode"`
	Expected          string  `json:"expected,omitempty"`
	Alert             bool    `json:"alert"`
	Review            bool    `json:"review"`
	Incomplete        bool    `json:"incomplete"`
	SimulatedWAFBlock bool    `json:"simulated_waf_block"`
	Family            string  `json:"family,omitempty"`
	Basis             string  `json:"basis,omitempty"`
	RiskScore         float64 `json:"risk_score"`
}

// SnapshotFile serializes a baseline or candidate evaluation run.
type SnapshotFile struct {
	Label       string           `json:"label"`
	Tier        string           `json:"tier"`
	GeneratedAt string           `json:"generated_at"`
	Records     []SnapshotRecord `json:"records"`
}

// SampleRegressionDiff describes one sample whose verdict changed between baseline and candidate.
type SampleRegressionDiff struct {
	ID         string  `json:"id"`
	ChangeType string  `json:"change_type"` // FIXED_FN, ELIMINATED_FP, REGRESSED_LOST_HIT, REGRESSED_NEW_FP, FAMILY_DRIFT, ALERT_FLIP
	Expected   string  `json:"expected,omitempty"`
	BaseAlert  bool    `json:"base_alert"`
	CandAlert  bool    `json:"cand_alert"`
	BaseFamily string  `json:"base_family,omitempty"`
	CandFamily string  `json:"cand_family,omitempty"`
	BaseRisk   float64 `json:"base_risk"`
	CandRisk   float64 `json:"cand_risk"`
	CandBasis  string  `json:"cand_basis,omitempty"`
}

// ReplayDiffReport summarizes incremental replay & historical degradation checks.
type ReplayDiffReport struct {
	InvalidComparison     string                 `json:"invalid_comparison,omitempty"`
	BaselineLabel         string                 `json:"baseline_label"`
	CandidateLabel        string                 `json:"candidate_label"`
	ComparedCases         int                    `json:"compared_cases"`
	FixedFN               int                    `json:"fixed_fn"`
	EliminatedFP          int                    `json:"eliminated_fp"`
	RegressedLostHits     int                    `json:"regressed_lost_hits"`
	RegressedNewFP        int                    `json:"regressed_new_fp"`
	FamilyDrifts          int                    `json:"family_drifts"`
	HasBlockingRegression bool                   `json:"has_blocking_regression"`
	Changes               []SampleRegressionDiff `json:"changes,omitempty"`
}
