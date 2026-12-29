package secvec

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/yaklang/secvec/internal/ordered"
)

var (
	modelMagic          = [4]byte{'S', 'V', 'E', 'C'}
	errInvalidModelFile = errors.New("secvec: invalid or corrupted .svmodel binary")
)

const (
	modelFormatVersionV1 uint16 = 1
	modelFormatVersionV2 uint16 = 2
	modelFormatVersionV3 uint16 = 3
)

// Prototype represents a learned sub-cluster centroid within a class of dimension InputDim (64/128/256).
type Prototype struct {
	UnitCenter []float32 `json:"unit_center"` // Tier-local normalized vector (len == Model.InputDim)
	RawMean    []float32 `json:"raw_mean"`    // Mean raw vector for white-box driver attribution
	RadiusP95  float32   `json:"radius_p95"`  // 95th-percentile cosine distance within sub-cluster
	Count      int       `json:"count"`       // Number of training samples assigned

	blockNormSq [4]float64
	normReady   bool
}

// ClassEntry stores taxonomy metadata and learned prototypes for a single class.
type ClassEntry struct {
	Meta       ClassMeta   `json:"meta"`
	Prototypes []Prototype `json:"prototypes"`
	TrainedMLP bool        `json:"trained_mlp"` // True if covered by the MLP / DeepV3 output layer
}

// AllowlistEntry stores an analyst-verified benign prototype capable of vetoing false-positive
// attack verdicts when an incoming vector matches within AllowlistCosThreshold (default 0.985)
// AND exhibits zero elevated exploit primitives, structural breakouts, or lexical 3/4-gram drift
// relative to the verified baseline (anti-smuggling differential lock).
type AllowlistEntry struct {
	ClassName string    `json:"class_name"`
	Prototype Prototype `json:"prototype"`

	classIdx int
}

// mlpWeights stores the legacy v2 2-layer ReLU neural head (InputDim -> HiddenDim -> OutClasses).
type mlpWeights struct {
	InputDim   int       `json:"input_dim"`
	HiddenDim  int       `json:"hidden_dim"`
	OutClasses int       `json:"out_classes"`
	W1         []float32 `json:"w1"` // [HiddenDim * InputDim]
	B1         []float32 `json:"b1"` // [HiddenDim]
	W2         []float32 `json:"w2"` // [OutClasses * HiddenDim]
	B2         []float32 `json:"b2"` // [OutClasses]

	w1T []float32 // Column-major [InputDim * HiddenDim] for sparse zero-skipping SAXPY
	w2T []float32 // Column-major [HiddenDim * OutClasses] for ReLU-sparse SAXPY
}

// deepHeadV3 stores the v3 paper-grade neural head:
// Low-Rank DCN-v2 Cross (R) -> Layer 1 SiLU (H1) -> Layer 2 ResSiLU (H2) -> Dual Linear + Sub-Center Cosine Metric Head.
type deepHeadV3 struct {
	InputDim   int       `json:"input_dim"`
	CrossRank  int       `json:"cross_rank"`
	Hidden1    int       `json:"hidden1"`
	Hidden2    int       `json:"hidden2"`
	OutClasses int       `json:"out_classes"`
	SubCenters int       `json:"sub_centers"`
	CosScale   float32   `json:"cos_scale"`
	CosAlpha   float32   `json:"cos_alpha"`
	CrossV     []float32 `json:"cross_v,omitempty"`  // [CrossRank * InputDim]
	CrossU     []float32 `json:"cross_u,omitempty"`  // [InputDim * CrossRank]
	CrossB     []float32 `json:"cross_b,omitempty"`  // [InputDim]
	W1         []float32 `json:"w1"`                 // [Hidden1 * InputDim]
	B1         []float32 `json:"b1"`                 // [Hidden1]
	W2         []float32 `json:"w2"`                 // [Hidden2 * Hidden1]
	B2         []float32 `json:"b2"`                 // [Hidden2]
	W3         []float32 `json:"w3"`                 // [OutClasses * Hidden2]
	B3         []float32 `json:"b3"`                 // [OutClasses]
	SubUnit    []float32 `json:"sub_unit,omitempty"` // [OutClasses * SubCenters * Hidden2] unit-normalized
}

// obliviousForestV3 stores a Matryoshka-compatible ensemble of symmetric (oblivious) decision trees
// fitted via 2nd-order Newton gradient boosting on neural logit residuals, plus optional
// Neyman-Pearson calibrated per-class logit biases.
type obliviousForestV3 struct {
	NumTrees   int       `json:"num_trees"`
	Depth      int       `json:"depth"`
	OutClasses int       `json:"out_classes"`
	FeatIdx    []uint16  `json:"feat_idx,omitempty"`    // [NumTrees * Depth]
	Thresholds []float32 `json:"thresholds,omitempty"`  // [NumTrees * Depth]
	LeafValues []float32 `json:"leaf_values,omitempty"` // [NumTrees * (1<<Depth) * OutClasses]
	ClassBias  []float32 `json:"class_bias,omitempty"`  // [OutClasses]
}

func (f *obliviousForestV3) clone() *obliviousForestV3 {
	if f == nil {
		return nil
	}
	return &obliviousForestV3{
		NumTrees:   f.NumTrees,
		Depth:      f.Depth,
		OutClasses: f.OutClasses,
		FeatIdx:    append([]uint16(nil), f.FeatIdx...),
		Thresholds: append([]float32(nil), f.Thresholds...),
		LeafValues: append([]float32(nil), f.LeafValues...),
		ClassBias:  append([]float32(nil), f.ClassBias...),
	}
}

// filterForDim retains only symmetric trees whose split features all lie strictly within [0, targetDim),
// providing native zero-retrain Matryoshka prefix compatibility on Model.Downgrade(targetDim).
func (f *obliviousForestV3) filterForDim(targetDim int) *obliviousForestV3 {
	if f == nil {
		return nil
	}
	if f.NumTrees <= 0 || f.Depth <= 0 || f.OutClasses <= 0 {
		if len(f.ClassBias) > 0 {
			return &obliviousForestV3{
				OutClasses: f.OutClasses,
				ClassBias:  append([]float32(nil), f.ClassBias...),
			}
		}
		return nil
	}
	numLeaves := 1 << uint(f.Depth)
	leafStride := numLeaves * f.OutClasses
	if len(f.FeatIdx) < f.NumTrees*f.Depth || len(f.Thresholds) < f.NumTrees*f.Depth ||
		len(f.LeafValues) < f.NumTrees*leafStride {
		return nil
	}
	var keptFeat []uint16
	var keptThr []float32
	var keptLeaves []float32
	kept := 0
	for t := 0; t < f.NumTrees; t++ {
		base := t * f.Depth
		ok := true
		for l := 0; l < f.Depth; l++ {
			if int(f.FeatIdx[base+l]) >= targetDim {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		kept++
		keptFeat = append(keptFeat, f.FeatIdx[base:base+f.Depth]...)
		keptThr = append(keptThr, f.Thresholds[base:base+f.Depth]...)
		lOff := t * leafStride
		keptLeaves = append(keptLeaves, f.LeafValues[lOff:lOff+leafStride]...)
	}
	if kept == 0 && len(f.ClassBias) == 0 {
		return nil
	}
	return &obliviousForestV3{
		NumTrees:   kept,
		Depth:      f.Depth,
		OutClasses: f.OutClasses,
		FeatIdx:    keptFeat,
		Thresholds: keptThr,
		LeafValues: keptLeaves,
		ClassBias:  append([]float32(nil), f.ClassBias...),
	}
}

func (f *obliviousForestV3) addLogitsPureGo(x []float32, usableD int, logits []float64) {
	if f == nil || len(logits) == 0 {
		return
	}
	outC := minInt(len(logits), f.OutClasses)
	if len(f.ClassBias) >= outC {
		for c := 0; c < outC; c++ {
			logits[c] += float64(f.ClassBias[c])
		}
	}
	if f.NumTrees <= 0 || f.Depth <= 0 || f.Depth > 10 || outC <= 0 {
		return
	}
	numLeaves := 1 << uint(f.Depth)
	leafStride := numLeaves * f.OutClasses
	if len(f.FeatIdx) < f.NumTrees*f.Depth || len(f.Thresholds) < f.NumTrees*f.Depth ||
		len(f.LeafValues) < f.NumTrees*leafStride {
		return
	}
	limD := minInt(usableD, len(x))
	// Interleave independent paths but accumulate the selected leaves in
	// tree order. Reassociation changes the result for mixed magnitudes.
	t := 0
	for ; t+4 <= f.NumTrees; t += 4 {
		var a, b, c, d int
		for l := 0; l < f.Depth; l++ {
			k := t*f.Depth + l
			a = a<<1 | f.splitBit(x, limD, k)
			b = b<<1 | f.splitBit(x, limD, k+f.Depth)
			c = c<<1 | f.splitBit(x, limD, k+2*f.Depth)
			d = d<<1 | f.splitBit(x, limD, k+3*f.Depth)
		}
		a = t*leafStride + a*f.OutClasses
		b = (t+1)*leafStride + b*f.OutClasses
		c = (t+2)*leafStride + c*f.OutClasses
		d = (t+3)*leafStride + d*f.OutClasses
		la, lb := f.LeafValues[a:a+outC], f.LeafValues[b:b+outC]
		lc, ld := f.LeafValues[c:c+outC], f.LeafValues[d:d+outC]
		for j := 0; j < outC; j++ {
			v := logits[j] + float64(la[j])
			v += float64(lb[j])
			v += float64(lc[j])
			logits[j] = v + float64(ld[j])
		}
	}
	for ; t < f.NumTrees; t++ {
		leaf := 0
		base := t * f.Depth
		for l := 0; l < f.Depth; l++ {
			leaf = (leaf << 1) | f.splitBit(x, limD, base+l)
		}
		lvOff := t*leafStride + leaf*f.OutClasses
		lv := f.LeafValues[lvOff : lvOff+outC]
		for c := 0; c < outC; c++ {
			logits[c] += float64(lv[c])
		}
	}
}

func (f *obliviousForestV3) splitBit(x []float32, limD, k int) int {
	fi := int(f.FeatIdx[k])
	if fi < limD && x[fi] > f.Thresholds[k] {
		return 1
	}
	return 0
}

// Model is a dynamic-dimension (64 / 128 / 256), serializable security vector classifier combining:
//  1. Tier-local Fisher-weighted Adaptive Multi-Prototype Centroids (supporting instant few-shot
//     incremental learning, active-subspace cross-tier matching, OOD rejection, and attribution),
//  2. A Matryoshka-regularized neural head (v3 Low-Rank DCN-v2 Cross + 2-Layer ResSiLU + Sub-Center
//     ArcFace/Cosine Metric Head, or legacy v2 2-layer ReLU MLP) that retains strong accuracy even
//     when truncated/downgraded to lower protocol tiers.
type Model struct {
	vectorCal, prefixVectorCal *neuralCalibration
	dampLexical                bool
	prefixTemp                 float32
	prefixBias                 []float32
	logitFusion                bool
	boundedSuppression         bool
	coherentCalibration        bool
	lexical                    LexicalResidualProjector
	Version                    string             `json:"version"`
	Space                      SpaceKind          `json:"space"`
	InputDim                   int                `json:"input_dim"` // 64, 128, or 256
	Classes                    []ClassEntry       `json:"classes"`
	FeatureWeights             []float32          `json:"feature_weights"` // len == InputDim
	OODMinSim                  float32            `json:"ood_min_sim"`
	ProtoTemp                  float32            `json:"proto_temp"`
	MLPTemp                    float32            `json:"mlp_temp"`
	MLP                        *mlpWeights        `json:"mlp,omitempty"`
	DeepV3                     *deepHeadV3        `json:"deep_v3,omitempty"`
	TreeV3                     *obliviousForestV3 `json:"tree_v3,omitempty"`

	// Analyst-verified benign prototypes for instant online false-positive veto (with anti-smuggling check).
	Allowlist             []AllowlistEntry `json:"allowlist,omitempty"`
	AllowlistCosThreshold float32          `json:"allowlist_cos_threshold,omitempty"`

	goSphere      *goSpherePlan
	goRows        [3]*ordered.Rows
	totalProtos   int
	protoColT     []float32     // Column-major [InputDim * totalProtos] for sparse SAXPY dot products
	protoInvNorm  [16][]float32 // Cached 1/sqrt(db) per 4-bit activeBlock mask
	classProtoOff []int         // Prefix sum [len(Classes)+1] into flattened prototypes
	fastReady     bool
	cFast         *cFastModel // 64-byte-aligned read-only C99 inference slab (single CGO call, 0 allocs/op)
}

// ClassScore holds a candidate class probability and similarity score.
type ClassScore struct {
	Label      string    `json:"label"`
	Confidence float32   `json:"confidence"`
	ProtoSim   float32   `json:"proto_sim"`
	Meta       ClassMeta `json:"meta"`
}

// ATTACKReport is an on-demand MITRE ATT&CK + CWE tactical breakdown and remediation card.
// Generated lazily via Prediction.GenerateATTACK() or Prediction.EnrichATTACK() so high-QPS
// CWE + confidence hot paths incur zero allocation and zero lookup overhead.
type ATTACKReport struct {
	CWE              string  `json:"cwe,omitempty"`
	CWENameCN        string  `json:"cwe_name_cn,omitempty"`
	TechniqueID      string  `json:"technique_id,omitempty"`
	TechniqueName    string  `json:"technique_name,omitempty"`
	TechniqueCN      string  `json:"technique_cn,omitempty"`
	TacticID         string  `json:"tactic_id,omitempty"`
	TacticName       string  `json:"tactic_name,omitempty"`
	TacticCN         string  `json:"tactic_cn,omitempty"`
	KillChainPhaseCN string  `json:"kill_chain_phase_cn,omitempty"`
	Severity         uint8   `json:"severity"`
	SeverityCN       string  `json:"severity_cn"`
	ProbabilityPct   float32 `json:"probability_pct"`
	CredibilityPct   float32 `json:"credibility_pct"`
	Tier             string  `json:"tier"`
	AttackMethodCN   string  `json:"attack_method_cn,omitempty"`
	DirectReadingCN  string  `json:"direct_reading_cn"`
	EvidenceCN       string  `json:"evidence_cn,omitempty"`
	TechniqueBasis   string  `json:"technique_basis,omitempty"` // "class_mapping" for a technique associated with the predicted family.
	VerificationCN   string  `json:"verification_cn,omitempty"` // Additional observations for an analyst to collect.
	MitigationCN     string  `json:"mitigation_cn,omitempty"`
}

// Prediction is the explainable verdict returned when judging a vector against a Model.
// Fast-path methods (PredictFast*) populate CWE, AttackID, CNName, CNDescription, Confidence,
// Credibility, and Tier with zero heap allocations; rich paths additionally fill TopK,
// TopDrivers, and ExplanationCN. Detailed ATT&CK intelligence is generated lazily via EnrichATTACK().
type Prediction struct {
	Label           string           `json:"label"`
	CNName          string           `json:"cn_name,omitempty"`        // 中文类别/攻击短名，如 "SQL 注入"
	CWE             string           `json:"cwe,omitempty"`            // 命中攻击时的 CWE 编号，如 "CWE-89"
	AttackID        string           `json:"attack_id,omitempty"`      // 命中攻击时的 MITRE ATT&CK 技术编号，如 "T1190"
	AttackTactic    string           `json:"attack_tactic,omitempty"`  // 命中攻击时的 MITRE ATT&CK 战术编号，如 "TA0001"
	CNDescription   string           `json:"cn_description,omitempty"` // 攻击方式或流量形态的中文描述
	ExplanationCN   string           `json:"explanation_cn,omitempty"` // 中文概率直读与白盒触发特征解释
	Confidence      float32          `json:"confidence"`               // 分类置信度 [0..1]
	Credibility     float32          `json:"credibility"`              // 误报校准后的真实告警可信度 [0..1]
	Tier            string           `json:"tier"`                     // 分诊可信度等级: T0_Benign .. T4_Critical
	AttackProb      float32          `json:"attack_prob"`              // Total probability mass on IsAttack classes
	ProtoSimilarity float32          `json:"proto_similarity"`
	EvaluatedDim    int              `json:"evaluated_dim"`
	IsAttack        bool             `json:"is_attack"`
	IsOOD           bool             `json:"is_ood"`
	AllowlistVetoed bool             `json:"allowlist_vetoed,omitempty"` // True when an attack verdict was vetoed by a verified allowlist prototype
	Meta            ClassMeta        `json:"meta"`
	TopK            []ClassScore     `json:"top_k,omitempty"`
	TopDrivers      []DimExplanation `json:"top_drivers,omitempty"`
	ATTACK          *ATTACKReport    `json:"attack_report,omitempty"` // 按需调用 EnrichATTACK() 填充，默认 nil 零开销
}

// Calibrated non-blocking triage tiers derived from empirical precision / false-discovery-rate
// audits across 31,822 external OOD payloads and 3,554 wild_holdout samples.
const (
	TierBenign   = "T0_Benign"   // !IsAttack or IsOOD: benign payload or context-suppressed code/doc/struct
	TierLowNoise = "T1_LowNoise" // Conf < 0.55, AttackProb < 0.60, or ProtoSim < 0.55 (high FP zone; log/cluster only)
	TierReview   = "T2_Review"   // Conf in [0.55, 0.80) (ambiguous syntax overlap zone, e.g. raw SQL SELECT; ~84% of OOD FPs sit < 0.80)
	TierHigh     = "T3_High"     // Conf in [0.80, 0.90) (97.1% OOD Precision / 99.7% wild_holdout Precision; priority SOC alert)
	TierCritical = "T4_Critical" // Conf >= 0.90 (99.94% OOD Precision / 100.0% wild_holdout Precision)
)

// AlertCredibility returns a calibrated [0..1] trust score for an attack verdict to help
// downstream triage distinguish genuine exploits from low-margin / split-benign-vote false positives.
// Returns 0 when !p.IsAttack or p.IsOOD.
func (p Prediction) AlertCredibility() float32 {
	if !p.IsAttack || p.IsOOD {
		return 0
	}
	c := p.Confidence
	if p.AttackProb > 0 && p.AttackProb < 0.60 {
		c *= p.AttackProb / 0.60
	}
	if p.ProtoSimilarity > 0 && p.ProtoSimilarity < 0.55 {
		c *= p.ProtoSimilarity / 0.55
	}
	if c < 0 {
		return 0
	}
	if c > 1 {
		return 1
	}
	return c
}

// TriageTier maps Prediction into one of 5 calibrated actionability tiers (T0_Benign .. T4_Critical).
func (p Prediction) TriageTier() string {
	if !p.IsAttack || p.IsOOD {
		return TierBenign
	}
	c := p.AlertCredibility()
	switch {
	case c >= 0.90:
		return TierCritical
	case c >= 0.80:
		return TierHigh
	case c >= 0.55 && (p.AttackProb == 0 || p.AttackProb >= 0.60) && (p.ProtoSimilarity == 0 || p.ProtoSimilarity >= 0.55):
		return TierReview
	default:
		return TierLowNoise
	}
}

func tierLabelCN(tier string) string {
	switch tier {
	case TierCritical:
		return "极高可信"
	case TierHigh:
		return "高可信"
	case TierReview:
		return "待复核"
	case TierLowNoise:
		return "低置信弱信号"
	default:
		return "正常/放行"
	}
}

func severityLabelCN(sev uint8, isAttack bool) string {
	if !isAttack {
		return "正常 (Benign)"
	}
	switch sev {
	case 4:
		return "严重 (Critical)"
	case 3:
		return "高危 (High)"
	case 2:
		return "中危 (Medium)"
	case 1:
		return "低危 (Low)"
	default:
		return "异常提示 (Info)"
	}
}

// BriefCN returns a direct Chinese interpretation focused on CWE + probability percentage + attack method,
// e.g. "[CWE-89] 94.8% 概率为 SQL 注入（校准可信度 94.8% · T4_Critical 极高可信）：SQL 数据库注入..."
func (p Prediction) BriefCN() string {
	if !p.IsAttack && !p.IsOOD && p.Confidence == 0 && p.AttackProb == 0 && p.ExplanationCN != "" {
		return p.ExplanationCN
	}
	var b strings.Builder
	b.Grow(112 + len(p.CNName) + len(p.CNDescription))
	p.writeBriefCN(&b)
	return b.String()
}

// Match fmt's fixed-point formatting of float32 operands. In particular
// percentage multiplication is rounded to float32 before conversion.
func writePredictionNumber(b *strings.Builder, x float32, digits int) {
	var buf [48]byte
	b.Write(strconv.AppendFloat(buf[:0], float64(x), 'f', digits, 32))
}

func (p *Prediction) writeBriefCN(b *strings.Builder) {
	cnName := p.CNName
	cnDesc := p.CNDescription
	if cnName == "" || cnDesc == "" {
		em := EnrichClassMeta(ClassMeta{
			Name:          p.Label,
			CNName:        p.Meta.CNName,
			CNDescription: p.Meta.CNDescription,
			Description:   p.Meta.Description,
		})
		if cnName == "" {
			cnName = em.CNName
		}
		if cnDesc == "" {
			cnDesc = em.CNDescription
		}
	}
	if cnName == "" {
		cnName = p.Label
	}
	switch {
	case !p.IsAttack && p.IsOOD:
		b.WriteString("[OOD 未知分布 · " + TierBenign + "] 未命中已知攻击模型（最近邻相似度 ")
		writePredictionNumber(b, p.ProtoSimilarity*100, 1)
		b.WriteByte('%')
		if cnName != "" {
			b.WriteString("，最接近：")
			b.WriteString(cnName)
		}
		b.WriteString("）")
		return
	case !p.IsAttack:
		if p.Confidence == 0 && p.AttackProb == 0 && p.ExplanationCN != "" {
			b.WriteString(p.ExplanationCN)
			return
		}
		b.WriteString("[正常 · " + TierBenign + "] ")
		writePredictionNumber(b, p.Confidence*100, 1)
		b.WriteString("% 概率为 ")
		b.WriteString(cnName)
		b.WriteString("（攻击总概率 ")
		writePredictionNumber(b, p.AttackProb*100, 1)
		b.WriteString("%）")
	default:
		tag := p.CWE
		if tag == "" {
			tag = p.Meta.CWE
		}
		if tag == "" {
			tag = p.Label
		}
		cred := p.Credibility
		if cred == 0 {
			cred = p.AlertCredibility()
		}
		tier := p.Tier
		if tier == "" {
			tier = p.TriageTier()
		}
		b.WriteByte('[')
		b.WriteString(tag)
		b.WriteString("] ")
		writePredictionNumber(b, p.Confidence*100, 1)
		b.WriteString("% 概率为 ")
		b.WriteString(cnName)
		b.WriteString("（校准可信度 ")
		writePredictionNumber(b, cred*100, 1)
		b.WriteString("% · ")
		b.WriteString(tier)
		b.WriteByte(' ')
		b.WriteString(tierLabelCN(tier))
		b.WriteString("）")
	}
	if cnDesc != "" {
		b.WriteString("：")
		b.WriteString(cnDesc)
	}
}

// ExplainCN returns the cached Chinese white-box explanation if present, or synthesizes one on demand.
func (p Prediction) ExplainCN() string {
	if p.ExplanationCN != "" {
		return p.ExplanationCN
	}
	return p.buildExplanationCN()
}

func (p Prediction) buildExplanationCN() string {
	var b strings.Builder
	size := 232 + len(p.CNName) + len(p.CNDescription) + len(p.CWE)
	if p.IsAttack {
		size += 96
	}
	for i := 0; i < min(3, len(p.TopDrivers)); i++ {
		size += max(len(p.TopDrivers[i].CNName), len(p.TopDrivers[i].Name)) + 12
	}
	b.Grow(size)
	p.writeBriefCN(&b)
	if len(p.TopDrivers) > 0 {
		b.WriteString("；白盒触发依据：")
		maxD := len(p.TopDrivers)
		if maxD > 3 {
			maxD = 3
		}
		for i := 0; i < maxD; i++ {
			if i > 0 {
				b.WriteString("、")
			}
			d := p.TopDrivers[i]
			name := d.CNName
			if name == "" {
				name = d.Name
			}
			b.WriteString(name)
			b.WriteByte('(')
			writePredictionNumber(&b, d.Value, 2)
			b.WriteByte(')')
		}
	}
	if p.IsAttack {
		b.WriteString("；原型相似度 ")
		writePredictionNumber(&b, p.ProtoSimilarity*100, 1)
		tier := p.Tier
		if tier == "" {
			tier = p.TriageTier()
		}
		switch tier {
		case TierCritical:
			b.WriteString("%，攻击意图明确且误报率极低，可直接用于高优告警或联动规则阻断。")
		case TierHigh:
			b.WriteString("%，位于高可信区间（外部 OOD 精确率约 97.1%），建议优先核验或告警阻断。")
		case TierReview:
			b.WriteString("%，位于待复核灰度区，可能与正常语法存在重叠，建议人工复核或结合精确规则判定。")
		default:
			b.WriteString("%、攻击总概率 ")
			writePredictionNumber(&b, p.AttackProb*100, 1)
			b.WriteString("%，存在类间投票分散或碰撞弱信号，仅建议审计落盘或聚类去重。")
		}
	} else if p.IsOOD {
		b.WriteString("；输入偏离已训练分布范围，按非阻断未知分布拒识处理。")
	} else if p.AttackProb >= 0.15 {
		b.WriteString("；白盒上下文/形态抑制生效（原型相似度 ")
		writePredictionNumber(&b, p.ProtoSimilarity*100, 1)
		b.WriteString("%），已消除误报风险。")
	} else {
		b.WriteString("；原型相似度 ")
		writePredictionNumber(&b, p.ProtoSimilarity*100, 1)
		b.WriteString("%，特征与正常样本基线高度吻合。")
	}
	return b.String()
}

// GenerateATTACK builds a structured MITRE ATT&CK + CWE tactical breakdown lazily on demand.
// Zero work is performed unless callers explicitly invoke GenerateATTACK() or EnrichATTACK().
func (p Prediction) GenerateATTACK() ATTACKReport {
	cred := p.Credibility
	if cred == 0 && p.IsAttack && !p.IsOOD {
		cred = p.AlertCredibility()
	}
	tier := p.Tier
	if tier == "" {
		tier = p.TriageTier()
	}
	cnDesc := p.CNDescription
	if cnDesc == "" {
		cnDesc = EnrichClassMeta(ClassMeta{Name: p.Label, CNDescription: p.Meta.CNDescription, Description: p.Meta.Description}).CNDescription
	}
	rep := ATTACKReport{
		Severity:        p.Meta.Severity,
		SeverityCN:      severityLabelCN(p.Meta.Severity, p.IsAttack),
		ProbabilityPct:  p.Confidence * 100,
		CredibilityPct:  cred * 100,
		Tier:            tier,
		AttackMethodCN:  cnDesc,
		DirectReadingCN: p.BriefCN(),
	}
	if len(p.TopDrivers) > 0 {
		var eb strings.Builder
		maxD := len(p.TopDrivers)
		if maxD > 4 {
			maxD = 4
		}
		for i := 0; i < maxD; i++ {
			if i > 0 {
				eb.WriteString("、")
			}
			d := p.TopDrivers[i]
			name := d.CNName
			if name == "" {
				name = d.Name
			}
			fmt.Fprintf(&eb, "%s=%.2f", name, d.Value)
		}
		fmt.Fprintf(&eb, "（原型相似度 %.1f%%）", p.ProtoSimilarity*100)
		rep.EvidenceCN = eb.String()
	} else {
		rep.EvidenceCN = fmt.Sprintf("原型相似度 %.1f%% / 攻击总概率 %.1f%%", p.ProtoSimilarity*100, p.AttackProb*100)
	}

	if !p.IsAttack {
		return rep
	}

	cwe := p.CWE
	if cwe == "" {
		cwe = p.Meta.CWE
	}
	techID := p.AttackID
	if techID == "" {
		techID = p.Meta.AttackID
	}
	tacticID := p.AttackTactic
	if tacticID == "" {
		tacticID = p.Meta.AttackTactic
	}

	rep.CWE = cwe
	cweNameCN, cweMitCN := LookupCWECN(cwe)
	rep.CWENameCN = cweNameCN

	tech := LookupATTACKTechnique(techID)
	rep.TechniqueID = techID
	rep.TechniqueName = tech.Name
	rep.TechniqueCN = tech.CNName
	rep.KillChainPhaseCN = tech.KillChainCN
	if techID != "" {
		rep.TechniqueBasis = "class_mapping"
		rep.VerificationCN = verificationForClass(p.Label)
	}

	tac := LookupATTACKTactic(tacticID)
	rep.TacticID = tacticID
	rep.TacticName = tac.Name
	rep.TacticCN = tac.CNName

	if cweMitCN != "" && tech.DefaultMitigationCN != "" {
		rep.MitigationCN = cweMitCN + " " + tech.DefaultMitigationCN
	} else if cweMitCN != "" {
		rep.MitigationCN = cweMitCN
	} else {
		rep.MitigationCN = tech.DefaultMitigationCN
	}
	return rep
}

// EnrichATTACK lazily populates Prediction.ATTACK (and ExplanationCN if unset) on demand and returns it.
func (p *Prediction) EnrichATTACK() *ATTACKReport {
	if p == nil {
		return nil
	}
	if p.ATTACK != nil {
		return p.ATTACK
	}
	if p.ExplanationCN == "" {
		p.ExplanationCN = p.buildExplanationCN()
	}
	rep := p.GenerateATTACK()
	p.ATTACK = &rep
	return p.ATTACK
}

// NewEmptyModel creates an empty 64d Model for incremental prototype learning (v1 compatible).
func NewEmptyModel(space SpaceKind) *Model {
	return NewEmptyModelWithDim(space, DimPVec)
}

// NewEmptyModelWithDim creates an empty Model of dimension inputDim (64, 128, or 256).
func NewEmptyModelWithDim(space SpaceKind, inputDim int) *Model {
	if !ValidInputDim(inputDim) {
		inputDim = DimPVec
	}
	fw := make([]float32, inputDim)
	for i := range fw {
		fw[i] = 1.0
	}
	return &Model{
		Version:        "2.0",
		Space:          space,
		InputDim:       inputDim,
		FeatureWeights: fw,
		OODMinSim:      0.50,
		ProtoTemp:      0.11,
		MLPTemp:        1.0,
	}
}

// Clone returns a copy of Model whose Classes slice can be safely mutated via LearnIncremental
// without affecting concurrent readers of the original Model.
func (m *Model) Clone() *Model {
	if m == nil {
		return nil
	}
	cp := *m
	cp.vectorCal, cp.prefixVectorCal = m.vectorCal.clone(), m.prefixVectorCal.clone()
	cp.prefixBias = append([]float32(nil), m.prefixBias...)
	if cp.InputDim == 0 {
		cp.InputDim = DimPVec
	}
	cp.FeatureWeights = append([]float32(nil), m.FeatureWeights...)
	cp.Classes = make([]ClassEntry, len(m.Classes))
	for i, c := range m.Classes {
		protos := make([]Prototype, len(c.Prototypes))
		for pi, p := range c.Prototypes {
			protos[pi] = Prototype{
				UnitCenter: append([]float32(nil), p.UnitCenter...),
				RawMean:    append([]float32(nil), p.RawMean...),
				RadiusP95:  p.RadiusP95,
				Count:      p.Count,
			}
		}
		cp.Classes[i] = ClassEntry{
			Meta:       c.Meta,
			Prototypes: protos,
			TrainedMLP: c.TrainedMLP,
		}
	}
	if m.MLP != nil {
		mlpCopy := *m.MLP
		mlpCopy.W1 = append([]float32(nil), m.MLP.W1...)
		mlpCopy.B1 = append([]float32(nil), m.MLP.B1...)
		mlpCopy.W2 = append([]float32(nil), m.MLP.W2...)
		mlpCopy.B2 = append([]float32(nil), m.MLP.B2...)
		cp.MLP = &mlpCopy
	}
	if m.DeepV3 != nil {
		v3 := *m.DeepV3
		v3.CrossV = append([]float32(nil), m.DeepV3.CrossV...)
		v3.CrossU = append([]float32(nil), m.DeepV3.CrossU...)
		v3.CrossB = append([]float32(nil), m.DeepV3.CrossB...)
		v3.W1 = append([]float32(nil), m.DeepV3.W1...)
		v3.B1 = append([]float32(nil), m.DeepV3.B1...)
		v3.W2 = append([]float32(nil), m.DeepV3.W2...)
		v3.B2 = append([]float32(nil), m.DeepV3.B2...)
		v3.W3 = append([]float32(nil), m.DeepV3.W3...)
		v3.B3 = append([]float32(nil), m.DeepV3.B3...)
		v3.SubUnit = append([]float32(nil), m.DeepV3.SubUnit...)
		cp.DeepV3 = &v3
	}
	if m.TreeV3 != nil {
		cp.TreeV3 = m.TreeV3.clone()
	}
	if len(m.Allowlist) > 0 {
		cp.Allowlist = make([]AllowlistEntry, len(m.Allowlist))
		for i, ae := range m.Allowlist {
			cp.Allowlist[i] = AllowlistEntry{
				ClassName: ae.ClassName,
				Prototype: Prototype{
					UnitCenter: append([]float32(nil), ae.Prototype.UnitCenter...),
					RawMean:    append([]float32(nil), ae.Prototype.RawMean...),
					RadiusP95:  ae.Prototype.RadiusP95,
					Count:      ae.Prototype.Count,
				},
			}
		}
	}
	cp.cFast = nil
	cp.refreshProtoNormCache()
	return &cp
}

// Downgrade produces a smaller lower-tier Model (targetDim in {64, 128} < m.InputDim)
// by slicing feature weights, prototypes, and the Matryoshka-trained neural input columns.
func (m *Model) Downgrade(targetDim int) (*Model, error) {
	if m == nil {
		return nil, errors.New("secvec: nil model")
	}
	curDim := m.effectiveDim()
	if !ValidInputDim(targetDim) {
		return nil, fmt.Errorf("secvec: invalid downgrade targetDim %d (want 64, 128, or 256)", targetDim)
	}
	if targetDim > curDim {
		return nil, fmt.Errorf("secvec: cannot downgrade %dd model to %dd (use Upgrade)", curDim, targetDim)
	}
	if targetDim == curDim {
		return m.Clone(), nil
	}

	ver := m.Version
	if ver == "" {
		ver = "2.0"
	}
	out := &Model{
		dampLexical:         m.dampLexical,
		lexical:             m.lexical,
		logitFusion:         m.logitFusion,
		boundedSuppression:  m.boundedSuppression,
		coherentCalibration: m.coherentCalibration,
		Version:             ver,
		Space:               m.Space,
		InputDim:            targetDim,
		FeatureWeights:      append([]float32(nil), m.FeatureWeights[:targetDim]...),
		OODMinSim:           m.OODMinSim,
		ProtoTemp:           m.ProtoTemp,
		MLPTemp:             m.MLPTemp,
		Classes:             make([]ClassEntry, len(m.Classes)),
	}
	for ci, ce := range m.Classes {
		protos := make([]Prototype, len(ce.Prototypes))
		for pi, p := range ce.Prototypes {
			protos[pi] = Prototype{
				UnitCenter: append([]float32(nil), p.UnitCenter[:targetDim]...),
				RawMean:    append([]float32(nil), p.RawMean[:targetDim]...),
				RadiusP95:  p.RadiusP95,
				Count:      p.Count,
			}
		}
		out.Classes[ci] = ClassEntry{
			Meta:       ce.Meta,
			Prototypes: protos,
			TrainedMLP: ce.TrainedMLP,
		}
	}
	if m.MLP != nil && m.MLP.HiddenDim > 0 {
		H := m.MLP.HiddenDim
		w1 := make([]float32, H*targetDim)
		for h := 0; h < H; h++ {
			copy(w1[h*targetDim:(h+1)*targetDim], m.MLP.W1[h*curDim:h*curDim+targetDim])
		}
		out.MLP = &mlpWeights{
			InputDim:   targetDim,
			HiddenDim:  H,
			OutClasses: m.MLP.OutClasses,
			W1:         w1,
			B1:         append([]float32(nil), m.MLP.B1...),
			W2:         append([]float32(nil), m.MLP.W2...),
			B2:         append([]float32(nil), m.MLP.B2...),
		}
	}
	if m.DeepV3 != nil && m.DeepV3.Hidden1 > 0 {
		src := m.DeepV3
		R := src.CrossRank
		H1 := src.Hidden1
		v3 := &deepHeadV3{
			InputDim:   targetDim,
			CrossRank:  R,
			Hidden1:    H1,
			Hidden2:    src.Hidden2,
			OutClasses: src.OutClasses,
			SubCenters: src.SubCenters,
			CosScale:   src.CosScale,
			CosAlpha:   src.CosAlpha,
			W1:         make([]float32, H1*targetDim),
			B1:         append([]float32(nil), src.B1...),
			W2:         append([]float32(nil), src.W2...),
			B2:         append([]float32(nil), src.B2...),
			W3:         append([]float32(nil), src.W3...),
			B3:         append([]float32(nil), src.B3...),
			SubUnit:    append([]float32(nil), src.SubUnit...),
		}
		for h := 0; h < H1; h++ {
			copy(v3.W1[h*targetDim:(h+1)*targetDim], src.W1[h*curDim:h*curDim+targetDim])
		}
		if R > 0 && len(src.CrossV) >= R*curDim && len(src.CrossU) >= curDim*R && len(src.CrossB) >= curDim {
			v3.CrossV = make([]float32, R*targetDim)
			for r := 0; r < R; r++ {
				copy(v3.CrossV[r*targetDim:(r+1)*targetDim], src.CrossV[r*curDim:r*curDim+targetDim])
			}
			v3.CrossU = append([]float32(nil), src.CrossU[:targetDim*R]...)
			v3.CrossB = append([]float32(nil), src.CrossB[:targetDim]...)
		}
		out.DeepV3 = v3
	}
	if m.TreeV3 != nil {
		out.TreeV3 = m.TreeV3.filterForDim(targetDim)
	}
	out.AllowlistCosThreshold = m.AllowlistCosThreshold
	if len(m.Allowlist) > 0 {
		out.Allowlist = make([]AllowlistEntry, len(m.Allowlist))
		for i, ae := range m.Allowlist {
			out.Allowlist[i] = AllowlistEntry{
				ClassName: ae.ClassName,
				Prototype: Prototype{
					UnitCenter: append([]float32(nil), ae.Prototype.UnitCenter[:minInt(targetDim, len(ae.Prototype.UnitCenter))]...),
					RawMean:    append([]float32(nil), ae.Prototype.RawMean[:minInt(targetDim, len(ae.Prototype.RawMean))]...),
					RadiusP95:  ae.Prototype.RadiusP95,
					Count:      ae.Prototype.Count,
				},
			}
			if len(out.Allowlist[i].Prototype.UnitCenter) < targetDim {
				uc := make([]float32, targetDim)
				copy(uc, out.Allowlist[i].Prototype.UnitCenter)
				out.Allowlist[i].Prototype.UnitCenter = uc
			}
			if len(out.Allowlist[i].Prototype.RawMean) < targetDim {
				rm := make([]float32, targetDim)
				copy(rm, out.Allowlist[i].Prototype.RawMean)
				out.Allowlist[i].Prototype.RawMean = rm
			}
		}
	}
	out.vectorCal, out.prefixVectorCal = m.vectorCal.clone(), m.prefixVectorCal.clone()
	if targetDim == DimPVec {
		out.vectorCal, out.prefixVectorCal = m.prefixVectorCal.clone(), nil
	}
	if targetDim == DimPVec && m.prefixTemp > 0 {
		if out.TreeV3 == nil {
			out.TreeV3 = &obliviousForestV3{OutClasses: len(m.prefixBias)}
		}
		out.MLPTemp = m.prefixTemp
		out.TreeV3.ClassBias = append([]float32(nil), m.prefixBias...)
	} else if targetDim > DimPVec {
		out.prefixTemp = m.prefixTemp
		out.prefixBias = append([]float32(nil), m.prefixBias...)
	}
	out.refreshProtoNormCache()
	return out, nil
}

// Upgrade zero-pads a lower-tier Model to targetDim (128 or 256 >= m.InputDim), preserving
// exact predictions on existing features while opening higher protocol dimensions for
// incremental prototype learning or fine-tuning.
func (m *Model) Upgrade(targetDim int) (*Model, error) {
	if m == nil {
		return nil, errors.New("secvec: nil model")
	}
	curDim := m.effectiveDim()
	if !ValidInputDim(targetDim) {
		return nil, fmt.Errorf("secvec: invalid upgrade targetDim %d (want 64, 128, or 256)", targetDim)
	}
	if targetDim < curDim {
		return nil, fmt.Errorf("secvec: cannot upgrade %dd model to %dd (use Downgrade)", curDim, targetDim)
	}
	if targetDim == curDim {
		return m.Clone(), nil
	}

	fw := make([]float32, targetDim)
	copy(fw, m.FeatureWeights)
	for i := curDim; i < targetDim; i++ {
		fw[i] = 1.0
	}
	ver := m.Version
	if ver == "" {
		ver = "2.0"
	}
	out := &Model{
		vectorCal: m.vectorCal.clone(), prefixVectorCal: m.prefixVectorCal.clone(),
		prefixTemp: m.prefixTemp, prefixBias: append([]float32(nil), m.prefixBias...),
		dampLexical:         m.dampLexical,
		lexical:             m.lexical,
		logitFusion:         m.logitFusion,
		boundedSuppression:  m.boundedSuppression,
		coherentCalibration: m.coherentCalibration,
		Version:             ver,
		Space:               m.Space,
		InputDim:            targetDim,
		FeatureWeights:      fw,
		OODMinSim:           m.OODMinSim,
		ProtoTemp:           m.ProtoTemp,
		MLPTemp:             m.MLPTemp,
		Classes:             make([]ClassEntry, len(m.Classes)),
	}
	for ci, ce := range m.Classes {
		protos := make([]Prototype, len(ce.Prototypes))
		for pi, p := range ce.Prototypes {
			uc := make([]float32, targetDim)
			rm := make([]float32, targetDim)
			copy(uc, p.UnitCenter)
			copy(rm, p.RawMean)
			protos[pi] = Prototype{
				UnitCenter: uc,
				RawMean:    rm,
				RadiusP95:  p.RadiusP95,
				Count:      p.Count,
			}
		}
		out.Classes[ci] = ClassEntry{
			Meta:       ce.Meta,
			Prototypes: protos,
			TrainedMLP: ce.TrainedMLP,
		}
	}
	if m.MLP != nil && m.MLP.HiddenDim > 0 {
		H := m.MLP.HiddenDim
		w1 := make([]float32, H*targetDim)
		for h := 0; h < H; h++ {
			copy(w1[h*targetDim:h*targetDim+curDim], m.MLP.W1[h*curDim:(h+1)*curDim])
		}
		out.MLP = &mlpWeights{
			InputDim:   targetDim,
			HiddenDim:  H,
			OutClasses: m.MLP.OutClasses,
			W1:         w1,
			B1:         append([]float32(nil), m.MLP.B1...),
			W2:         append([]float32(nil), m.MLP.W2...),
			B2:         append([]float32(nil), m.MLP.B2...),
		}
	}
	if m.DeepV3 != nil && m.DeepV3.Hidden1 > 0 {
		src := m.DeepV3
		R := src.CrossRank
		H1 := src.Hidden1
		v3 := &deepHeadV3{
			InputDim:   targetDim,
			CrossRank:  R,
			Hidden1:    H1,
			Hidden2:    src.Hidden2,
			OutClasses: src.OutClasses,
			SubCenters: src.SubCenters,
			CosScale:   src.CosScale,
			CosAlpha:   src.CosAlpha,
			W1:         make([]float32, H1*targetDim),
			B1:         append([]float32(nil), src.B1...),
			W2:         append([]float32(nil), src.W2...),
			B2:         append([]float32(nil), src.B2...),
			W3:         append([]float32(nil), src.W3...),
			B3:         append([]float32(nil), src.B3...),
			SubUnit:    append([]float32(nil), src.SubUnit...),
		}
		for h := 0; h < H1; h++ {
			copy(v3.W1[h*targetDim:h*targetDim+curDim], src.W1[h*curDim:(h+1)*curDim])
		}
		if R > 0 && len(src.CrossV) >= R*curDim && len(src.CrossU) >= curDim*R && len(src.CrossB) >= curDim {
			v3.CrossV = make([]float32, R*targetDim)
			for r := 0; r < R; r++ {
				copy(v3.CrossV[r*targetDim:r*targetDim+curDim], src.CrossV[r*curDim:(r+1)*curDim])
			}
			v3.CrossU = make([]float32, targetDim*R)
			copy(v3.CrossU[:curDim*R], src.CrossU[:curDim*R])
			v3.CrossB = make([]float32, targetDim)
			copy(v3.CrossB[:curDim], src.CrossB[:curDim])
		}
		out.DeepV3 = v3
	}
	if m.TreeV3 != nil {
		out.TreeV3 = m.TreeV3.clone()
	}
	out.AllowlistCosThreshold = m.AllowlistCosThreshold
	if len(m.Allowlist) > 0 {
		out.Allowlist = make([]AllowlistEntry, len(m.Allowlist))
		for i, ae := range m.Allowlist {
			uc := make([]float32, targetDim)
			rm := make([]float32, targetDim)
			copy(uc, ae.Prototype.UnitCenter)
			copy(rm, ae.Prototype.RawMean)
			out.Allowlist[i] = AllowlistEntry{
				ClassName: ae.ClassName,
				Prototype: Prototype{
					UnitCenter: uc,
					RawMean:    rm,
					RadiusP95:  ae.Prototype.RadiusP95,
					Count:      ae.Prototype.Count,
				},
			}
		}
	}
	out.refreshProtoNormCache()
	return out, nil
}

// ObliviousTreeCount returns the number of active symmetric residual decision trees in the Model.
func (m *Model) ObliviousTreeCount() int {
	if m == nil || m.TreeV3 == nil {
		return 0
	}
	return m.TreeV3.NumTrees
}

// refreshProtoNormCache precomputes per-64d-block weighted prototype L2^2 norms,
// column-major sparse SAXPY matrices (protoColT, w1T, w2T), and the 64-byte-aligned
// C99 fused inference slab so PredictSlice executes in a single CGO call with 0 allocs/op.
func (m *Model) refreshProtoNormCache() {
	if m == nil {
		return
	}
	D := m.effectiveDim()
	fw := m.FeatureWeights
	totalP := 0
	m.classProtoOff = make([]int, len(m.Classes)+1)
	for ci := range m.Classes {
		m.classProtoOff[ci] = totalP
		protos := m.Classes[ci].Prototypes
		for pi := range protos {
			p := &protos[pi]
			p.blockNormSq = [4]float64{}
			n := minInt(D, minInt(len(p.UnitCenter), len(fw)))
			for b := 0; b*64+64 <= n && b < 4; b++ {
				base := b * 64
				var sum float64
				for off := 0; off < 64; off++ {
					idx := base + off
					bv := float64(p.UnitCenter[idx])
					sum += float64(fw[idx]) * bv * bv
				}
				p.blockNormSq[b] = sum
			}
			p.normReady = true
		}
		totalP += len(protos)
	}
	m.classProtoOff[len(m.Classes)] = totalP
	m.totalProtos = totalP

	for i := range m.Allowlist {
		ae := &m.Allowlist[i]
		ae.classIdx = -1
		for ci := range m.Classes {
			if m.Classes[ci].Meta.Name == ae.ClassName {
				if !m.Classes[ci].Meta.IsAttack {
					ae.classIdx = ci
				}
				break
			}
		}
		p := &ae.Prototype
		p.blockNormSq = [4]float64{}
		n := minInt(D, minInt(len(p.UnitCenter), len(fw)))
		for b := 0; b*64+64 <= n && b < 4; b++ {
			base := b * 64
			var sum float64
			for off := 0; off < 64; off++ {
				idx := base + off
				bv := float64(p.UnitCenter[idx])
				sum += float64(fw[idx]) * bv * bv
			}
			p.blockNormSq[b] = sum
		}
		p.normReady = true
	}

	if totalP > 0 && len(fw) >= D {
		colT := make([]float32, D*totalP)
		var invMasks [16][]float32
		numBlocks := D / 64
		maxMask := 1 << uint(numBlocks)
		for mask := 1; mask < maxMask && mask < 16; mask++ {
			invMasks[mask] = make([]float32, totalP)
		}
		pFlat := 0
		for ci := range m.Classes {
			for pi := range m.Classes[ci].Prototypes {
				p := &m.Classes[ci].Prototypes[pi]
				if len(p.UnitCenter) >= D {
					for d := 0; d < D; d++ {
						colT[d*totalP+pFlat] = p.UnitCenter[d]
					}
				}
				for mask := 1; mask < maxMask && mask < 16; mask++ {
					var db float64
					for b := 0; b < numBlocks && b < 4; b++ {
						if (mask & (1 << uint(b))) != 0 {
							db += p.blockNormSq[b]
						}
					}
					if db >= 1e-12 {
						invMasks[mask][pFlat] = float32(1.0 / math.Sqrt(db))
					}
				}
				pFlat++
			}
		}
		m.protoColT = colT
		m.protoInvNorm = invMasks
		m.fastReady = true
	} else {
		m.fastReady = false
	}

	if m.MLP != nil && m.MLP.HiddenDim > 0 && m.MLP.OutClasses > 0 {
		inD := m.MLP.InputDim
		if inD <= 0 {
			inD = D
		}
		H := m.MLP.HiddenDim
		C := m.MLP.OutClasses
		if len(m.MLP.W1) >= H*inD {
			w1T := make([]float32, inD*H)
			for h := 0; h < H; h++ {
				row := m.MLP.W1[h*inD : (h+1)*inD]
				for d := 0; d < inD; d++ {
					w1T[d*H+h] = row[d]
				}
			}
			m.MLP.w1T = w1T
		}
		if len(m.MLP.W2) >= C*H {
			w2T := make([]float32, H*C)
			for c := 0; c < C; c++ {
				row := m.MLP.W2[c*H : (c+1)*H]
				for h := 0; h < H; h++ {
					w2T[h*C+c] = row[h]
				}
			}
			m.MLP.w2T = w2T
		}
	}

	m.goSphere = nil
	if !hasCFastNN {
		m.goSphere = m.planGoSpheres()
	}
	m.goRows = [3]*ordered.Rows{}
	if h := m.DeepV3; !hasCFastNN && h != nil && h.OutClasses > 0 && h.OutClasses <= 64 {
		m.goRows[0] = ordered.Pack(h.W2, h.Hidden2, h.Hidden1)
		m.goRows[1] = ordered.Pack(h.W3, h.OutClasses, h.Hidden2)
		if h.SubCenters > 0 && h.SubCenters <= 256 {
			m.goRows[2] = ordered.Pack(h.SubUnit, h.OutClasses*h.SubCenters, h.Hidden2)
		}
	}
	m.cFast = buildCFastModel(m)
}

func (m *Model) effectiveDim() int {
	if m.InputDim == DimPVec || m.InputDim == DimPVec2x || m.InputDim == DimPVec4x {
		return m.InputDim
	}
	if len(m.FeatureWeights) > 0 {
		return len(m.FeatureWeights)
	}
	return DimPVec
}

func prepareMLPInputInto(dst, raw, unit []float32, space SpaceKind) {
	n := len(raw)
	switch space {
	case SpaceFlow:
		for i := 0; i < n; i++ {
			switch {
			case i >= 88 && i <= 119:
				dst[i] = raw[i] * 1.40 // Prioritize white-box HTTP WAF/NDR protocol & interaction dimensions
			case (i >= 24 && i <= 39) || (i >= 60 && i <= 87):
				dst[i] = raw[i] // Keep canonicalized payload security primitives, traffic context [60..63], disambiguated [84..87], & suppressors
			case i < 24:
				dst[i] = raw[i] * 0.40 // Damp raw parameter scalar morphology
			default:
				dst[i] = unit[i] * 0.15 // Damp parameter/route hash sketches so unseen URLs generalize
			}
		}
	case SpaceWire:
		for i := 0; i < n; i++ {
			switch {
			case i >= 128 && i <= 183:
				dst[i] = raw[i] * 1.35 // Prioritize white-box L4/TLS/High-Freq Attacker/RawProto metrics
			case allDimSpecs[i].Kind == InterpWhiteBox:
				dst[i] = raw[i] * 0.80
			case i >= 184 && i <= 191:
				dst[i] = unit[i] * 0.85 // Packet rhythm spectrum
			default:
				dst[i] = unit[i] * 0.25 // Damp opaque sketches for cross-host generalization
			}
		}
	default: // SpacePayload
		for i := 0; i < n; i++ {
			if i >= Dim2xHasHTTPCtx {
				dst[i] = 0 // HTTP slots [88..127] belong exclusively to SpaceFlow
				continue
			}
			switch allDimSpecs[i].Kind {
			case InterpWhiteBox:
				dst[i] = raw[i]
			case InterpGreyBox:
				dst[i] = unit[i] * 0.90
			default: // InterpOpaque reserved for Prototypes / Clustering / Incremental OOD, zeroed in supervised neural head
				dst[i] = 0
			}
		}
	}
}

func silu64(x float64) float64 {
	if x >= 0 {
		return x / (1.0 + math.Exp(-x))
	}
	e := math.Exp(x)
	return x * (e / (1.0 + e))
}

// forwardPureGo computes exact pure-Go DeepV3 logits and max sub-center cosine similarity (reference parity for C99 kernel).
func (v3 *deepHeadV3) forwardPureGo(x []float32, outLogits []float64) float32 {
	return v3.forwardRows(x, outLogits, headRows{})
}

type headRows [3]ordered.VerifiedRows

func addPackedRows(plan ordered.VerifiedRows, dst []float64, weights []float32, base int, x []float64) {
	taken := plan.Dense(dst, base, x)
	if taken < len(dst) {
		addDenseRows(dst[taken:], weights[taken*len(x):], x)
	}
}

func (v3 *deepHeadV3) forwardRows(x []float32, outLogits []float64, rows headRows) float32 {
	D := v3.InputDim
	usableD := minInt(len(x), D)
	R := v3.CrossRank
	H1 := v3.Hidden1
	H2 := v3.Hidden2
	C := minInt(len(outLogits), v3.OutClasses)

	var xcBuf [DimPVec4x]float64
	xc := xcBuf[:usableD]
	for d, v := range x[:usableD] {
		xc[d] = float64(v)
	}
	if R > 0 && len(v3.CrossV) >= R*D && len(v3.CrossU) >= D*R && len(v3.CrossB) >= D {
		var zcBuf [32]float64
		zc := zcBuf[:R]
		addSparseRows(zc, v3.CrossV, D, xc)
		for d, xd := range xc {
			if xd == 0 {
				xc[d] = 0
				continue
			}
			ud := v3.CrossU[d*R : (d+1)*R]
			u := float64(v3.CrossB[d])
			for r := 0; r < R; r++ {
				u += float64(ud[r]) * zc[r]
			}
			xc[d] = xd * (1.0 + u)
		}
	}

	var h1Buf [192]float64
	h1 := h1Buf[:H1]
	for h, v := range v3.B1[:H1] {
		h1[h] = float64(v)
	}
	addSparseRows(h1, v3.W1, D, xc)
	for h, acc := range h1 {
		h1[h] = silu64(acc)
	}

	var h2Buf [128]float64
	h2 := h2Buf[:H2]
	for j, v := range v3.B2[:H2] {
		h2[j] = float64(v)
	}
	addPackedRows(rows[0], h2, v3.W2, 0, h1)
	normSq := 1e-8
	for j, acc := range h2 {
		val := silu64(acc)
		if j < H1 {
			val += h1[j]
		}
		h2[j] = val
		normSq += val * val
	}

	for c, v := range v3.B3[:C] {
		outLogits[c] = float64(v)
	}
	addPackedRows(rows[1], outLogits[:C], v3.W3, 0, h2)
	if v3.SubCenters <= 0 || len(v3.SubUnit) < C*v3.SubCenters*H2 || !(v3.CosAlpha > 0) {
		return -1
	}

	invNorm := 1.0 / math.Sqrt(normSq)
	var ehatBuf [128]float64
	ehat := ehatBuf[:H2]
	for j := 0; j < H2; j++ {
		ehat[j] = h2[j] * invNorm
	}

	linW := 1.0 - float64(v3.CosAlpha)
	cosW := float64(v3.CosAlpha) * float64(v3.CosScale)
	bestMetricSim := float32(-1.0)

	// Work in bounded blocks even for models with many sub-centers.
	// A class can span a block boundary.
	var block [48]float64
	c, k, bestCos := 0, 0, -1.0
	for i, n := 0, C*v3.SubCenters; i < n; i += len(block) {
		sims := block[:min(n-i, len(block))]
		clear(sims)
		addPackedRows(rows[2], sims, v3.SubUnit[i*H2:], i, ehat)
		for _, dot := range sims {
			if dot > bestCos {
				bestCos = dot
			}
			k++
			if k < v3.SubCenters {
				continue
			}
			if float32(bestCos) > bestMetricSim {
				bestMetricSim = float32(bestCos)
			}
			outLogits[c] = linW*outLogits[c] + cosW*bestCos
			c++
			k, bestCos = 0, -1.0
		}
	}
	return bestMetricSim
}

func softmaxIntoFloat32(dst []float32, logits []float64, temp float64) {
	if temp <= 0.05 {
		temp = 1.0
	}
	invT := 1.0 / temp
	maxL := -1e30
	for _, v := range logits {
		if v*invT > maxL {
			maxL = v * invT
		}
	}
	var sum float64
	for i, v := range logits {
		e := math.Exp(v*invT - maxL)
		dst[i] = float32(e)
		sum += e
	}
	if sum > 0 {
		invS := float32(1.0 / sum)
		for i := range dst {
			dst[i] *= invS
		}
	}
}

// Predict judges a 64d PVec against the Model (auto-upgrading if Model is 128d/256d).
func (m *Model) Predict(rawVec PVec) Prediction {
	return m.PredictSlice(rawVec[:])
}

// Predict2x judges a 128d PVec2x against the Model (auto-slicing if Model is 64d, or zero-padding if 256d).
func (m *Model) Predict2x(rawVec PVec2x) Prediction {
	return m.PredictSlice(rawVec[:])
}

// Predict4x judges a 256d PVec4x against the Model (auto-slicing if Model is 64d/128d).
func (m *Model) Predict4x(rawVec PVec4x) Prediction {
	return m.PredictSlice(rawVec[:])
}

// PredictFast judges a 64d PVec with zero heap allocations, populating direct CWE, ATT&CK ID,
// Chinese name/description, Confidence, Credibility, and Tier while skipping TopK, TopDrivers,
// ExplanationCN, and lazy ATT&CK enrichment (which can be requested later via BriefCN/EnrichATTACK).
func (m *Model) PredictFast(rawVec PVec) Prediction {
	return m.predictSliceCore(rawVec[:], false)
}

// PredictFast2x judges a 128d PVec2x with zero heap allocations (CWE + confidence direct verdict).
func (m *Model) PredictFast2x(rawVec PVec2x) Prediction {
	return m.predictSliceCore(rawVec[:], false)
}

// PredictFast2xBatch classifies vectors in input order with the same verdicts as
// PredictFast2x. Pass an output slice with sufficient capacity to reuse it.
func (m *Model) PredictFast2xBatch(vecs []PVec2x, out []Prediction) []Prediction {
	if cap(out) < len(vecs) {
		out = make([]Prediction, len(vecs))
	} else {
		out = out[:len(vecs)]
	}
	if len(vecs) == 0 {
		return out
	}
	// Do not let an unavailable embedding enter either fused backend.
	start := 0
	for i := range vecs {
		if unavailablePayload(vecs[i][:]) {
			m.predictAvailableRows(vecs[start:i], out[start:i])
			out[i] = unavailablePrediction()
			start = i + 1
		}
	}
	m.predictAvailableRows(vecs[start:], out[start:])
	return out
}
func unavailablePrediction() Prediction {
	return Prediction{Label: ClassUnknownUnclassified, IsOOD: true, Tier: TierReview}
}
func (m *Model) predictAvailableRows(vecs []PVec2x, out []Prediction) {
	if len(vecs) == 0 {
		return
	}
	if m.canFuseFastVerdicts() {
		m.predictBatchViaC(vecs, out, nil, nil)
	} else if !hasCFastNN && m != nil && len(m.Classes) > 0 && len(vecs) > 1 {
		m.predictGoBatch(vecs, out)
	} else {
		for i := range vecs {
			out[i] = m.PredictFast2x(vecs[i])
		}
	}
}

// Keep the cache local to this call. Even if a custom model changes
// between batches, no verdict or unchecked weight tile can outlive it.
func (m *Model) predictGoBatch(vecs []PVec2x, out []Prediction) {
	var rows headRows
	if h := m.DeepV3; h != nil && len(vecs) >= 4 {
		rows = headRows{m.goRows[0].Verify(h.W2), m.goRows[1].Verify(h.W3), m.goRows[2].Verify(h.SubUnit)}
	}
	var residual [64]float32
	last := -1
	for i := range vecs {
		if last >= 0 && identicalVector(&vecs[last], &vecs[i]) {
			out[i] = out[last]
			continue
		}
		inSlice := vecs[i][:]
		var envBuf [DimPVec2x]float32
		if m.boundedSuppression && m.Space == SpacePayload && applyBoundedSuppressionSlice(envBuf[:], inSlice, m.effectiveDim()) {
			inSlice = envBuf[:]
		}
		out[i] = m.predictHeadsWithRows(inSlice, &residual, true, false, false, nil, rows, nil)
		if !out[i].IsAttack && !out[i].IsOOD {
			last = i
		}
	}
}

func identicalVector(a, b *PVec2x) bool {
	for i, x := range a {
		if math.Float32bits(x) != math.Float32bits(b[i]) {
			return false
		}
	}
	return true
}

func (m *Model) canFuseFastVerdicts() bool {
	return hasCFastNN && m != nil && m.cFast != nil && len(m.Classes) > 1 && len(m.Classes) <= 64 && len(m.Allowlist) == 0
}

// PredictFast4x judges a 256d PVec4x with zero heap allocations (CWE + confidence direct verdict).
func (m *Model) PredictFast4x(rawVec PVec4x) Prediction {
	return m.predictSliceCore(rawVec[:], false)
}

// PredictFastSlice judges any 64d, 128d, or 256d slice with zero heap allocations on standard models.
func (m *Model) PredictFastSlice(rawIn []float32) Prediction {
	return m.predictSliceCore(rawIn, false)
}

// PredictSlice judges any 64d, 128d, or 256d vector slice against m with automatic
// prefix truncation (high-dim vec -> low-dim model) or zero-padded orthogonal upgrade
// (low-dim vec -> high-dim model), returning TopK, white-box TopDrivers, and Chinese explanations.
func (m *Model) PredictSlice(rawIn []float32) Prediction {
	return m.predictSliceCore(rawIn, true)
}

func (m *Model) predictSliceCore(rawIn []float32, withExplain bool) Prediction {
	return m.predictSliceCoreMode(rawIn, withExplain, true)
}

// Preserve the original safeguard for legacy models. A lexical model only
// falls back for document-like inputs when its positive lexical evidence is
// weak. The permitted attack mass decreases smoothly with primitive strength.
func (m *Model) preferBenign(logitFusion, doc bool, prim, anomaly float32, noEncoding bool, mass float64, lexicalAttack float32) bool {
	if logitFusion {
		return m.dampLexical && doc && prim < 0.12 && lexicalAttack < 0.5 &&
			mass < 0.55+0.20*(1-float64(prim)/0.12)
	}
	return (doc && (mass < 0.55 || (prim < 0.15 && mass < 0.75))) ||
		(prim < 0.08 && anomaly < 0.35 && noEncoding && mass < 0.78) ||
		(prim < 0.12 && anomaly < 0.45 && mass < 0.52)
}

// nearHeadTie mirrors the compact C check for the exhaustive explanation
// path. Either side of a comparison can move by the 1e-5 backend tolerance.
// Only the two best benign scores can matter to preferBenign.
func (m *Model) nearHeadTie(order []int, scores []float64, attackMass float64) bool {
	const gap = 2e-5
	if len(order) < 2 {
		return false
	}
	if scores[order[0]]-scores[order[1]] <= gap {
		return true
	}
	if m.Space != SpacePayload || !m.Classes[order[0]].Meta.IsAttack || attackMass > 0.78+gap {
		return false
	}
	first := -1
	for _, i := range order[1:] {
		if !m.Classes[i].Meta.IsAttack {
			if first >= 0 {
				return scores[first]-scores[i] <= gap
			}
			first = i
		}
	}
	return false
}

func (m *Model) finishFastVerdict(rawIn []float32, D int, v cFastVerdict, vectorOnly bool) Prediction {
	numC := len(m.Classes)
	evalLen := minInt(len(rawIn), D)
	raw := rawIn[:evalLen]

	var maxPrim, maxSupp, structAnom float32
	if m.Space == SpacePayload {
		for i := DimPrimSQLDML; i <= DimPrimPromptInj && i < evalLen; i++ {
			if raw[i] > maxPrim {
				maxPrim = raw[i]
			}
		}
		if DimReconScannerSignal < evalLen && raw[DimReconScannerSignal] > maxPrim {
			maxPrim = raw[DimReconScannerSignal]
		}
		if DimCrawlerBotSignal < evalLen && raw[DimCrawlerBotSignal] > maxSupp {
			maxSupp = raw[DimCrawlerBotSignal]
		}
		if DimBenignConfigSysSignal < evalLen && raw[DimBenignConfigSysSignal] > maxSupp {
			maxSupp = raw[DimBenignConfigSysSignal]
		}
		if D >= DimPVec2x {
			for i := Dim2xSubSQLiUnionStack; i <= Dim2xSubURLAuthorityRisk && i < evalLen; i++ {
				if i <= Dim2xFormatProtoAnomaly || i >= Dim2xMultiPrimConfirm {
					if raw[i] > maxPrim {
						maxPrim = raw[i]
					}
				} else if raw[i] > maxSupp {
					maxSupp = raw[i]
				}
			}
		}
		for _, sd := range [4]int{DimBinaryCtrlRatio, DimQuoteImbalance, DimWeirdWhitespace, DimCommentNullSignal} {
			if sd < evalLen && raw[sd] > structAnom {
				structAnom = raw[sd]
			}
		}
		if DimNestedEncodeDepth < evalLen && raw[DimNestedEncodeDepth] >= 0.55 && raw[DimNestedEncodeDepth] > structAnom {
			structAnom = raw[DimNestedEncodeDepth]
		}
	}

	hasDocOrCodeSupp := (DimCrawlerBotSignal < evalLen && raw[DimCrawlerBotSignal] >= 0.75) ||
		(DimBenignConfigSysSignal < evalLen && raw[DimBenignConfigSysSignal] >= 0.85) ||
		(evalLen >= DimPVec2x &&
			(raw[Dim2xSuppressArticleHTML] >= 0.75 || raw[Dim2xSuppressProse] >= 0.85 ||
				raw[Dim2xSuppressMinifiedJS] >= 0.75 || raw[Dim2xSuppressSourceCode] >= 0.75))

	winIdx := v.winIdx
	winSim := v.winSim
	conf := v.winScore
	atkMass := v.atkMass
	maxSim := v.maxSim
	metricMaxSim := v.metricMaxSim

	fellBackToBenign := false
	if m.Space == SpacePayload && m.Classes[winIdx].Meta.IsAttack && m.Classes[winIdx].TrainedMLP {
		noEnc := DimNestedEncodeDepth >= evalLen || raw[DimNestedEncodeDepth] < 0.35
		if m.preferBenign(m.logitFusion && !(vectorOnly && m.vectorCal != nil && m.vectorCal.Arithmetic), hasDocOrCodeSupp, maxPrim, structAnom, noEnc, atkMass, v.lexicalAttack) {
			if v.bestBenignIdx >= 0 {
				winIdx = v.bestBenignIdx
				winSim = v.bestBenignSim
				conf = v.bestBenignScore
				fellBackToBenign = true
			}
		}
	}

	winEntry := m.Classes[winIdx]
	if fellBackToBenign && 1.0-atkMass > float64(conf) {
		conf = float32(1.0 - atkMass)
	}
	oodFloor := m.OODMinSim
	if oodFloor <= 0 {
		oodFloor = 0.48
	}
	isOOD := maxSim < oodFloor

	abstained := false
	if m.Space == SpacePayload && numC >= 10 && maxPrim < 0.15 && maxSupp < 0.35 {
		if isOOD {
			abstained = true
		} else if winEntry.TrainedMLP && D >= 7 {
			getRaw := func(idx int) float32 {
				if idx < evalLen {
					return raw[idx]
				}
				return 0
			}
			noMorphAnchor := getRaw(DimNumericPurity) < 0.45 && getRaw(DimAlphaIdentPurity) < 0.45 &&
				getRaw(DimHashLike) < 0.45 && getRaw(DimB64JWTLike) < 0.45 &&
				getRaw(DimStructuredLike) < 0.45 && getRaw(DimURIPathLike) < 0.45 &&
				getRaw(DimNaturalTextLike) < 0.45
			farMetric := metricMaxSim >= 0 && metricMaxSim < 0.52 && maxSim < 0.75 && conf < 0.58
			farProto := maxSim < 0.64 && conf < 0.56
			if noMorphAnchor && (farProto || farMetric) {
				abstained = true
				isOOD = true
			}
		}
	}

	if isOOD {
		scale := clamp01(float64(maxSim) / float64(oodFloor))
		conf *= scale
		atkMass *= float64(scale)
	}

	if abstained {
		unkMeta := LookupClassMeta(ClassUnknownUnclassified)
		return Prediction{
			Label:           unkMeta.Name,
			CNName:          unkMeta.CNName,
			CNDescription:   unkMeta.CNDescription,
			Meta:            unkMeta,
			Confidence:      conf,
			AttackProb:      clamp01(atkMass),
			ProtoSimilarity: maxSim,
			EvaluatedDim:    evalLen,
			IsAttack:        false,
			IsOOD:           true,
			Tier:            TierBenign,
		}
	}

	isAttack := winEntry.Meta.IsAttack && !isOOD
	atkProb := clamp01(atkMass)
	if m.coherentCalibration {
		atkProb = reconcileCoherentAttackProb(atkMass, isAttack, isOOD)
	}
	pred := Prediction{
		Label:           winEntry.Meta.Name,
		CNName:          winEntry.Meta.CNName,
		CNDescription:   winEntry.Meta.CNDescription,
		Meta:            winEntry.Meta,
		Confidence:      conf,
		AttackProb:      atkProb,
		ProtoSimilarity: winSim,
		EvaluatedDim:    evalLen,
		IsAttack:        isAttack,
		IsOOD:           isOOD,
	}
	if isAttack {
		pred.CWE = winEntry.Meta.CWE
		pred.AttackID = winEntry.Meta.AttackID
		pred.AttackTactic = winEntry.Meta.AttackTactic
	}
	pred.Credibility = pred.AlertCredibility()
	pred.Tier = pred.TriageTier()
	return pred
}

func (m *Model) predictSliceCoreMode(rawIn []float32, withExplain, allowCFast bool) Prediction {
	return m.predictWithPayload(rawIn, nil, withExplain, allowCFast)
}

// PredictPayload2x uses the optional lexical head when original bytes are available.
func (m *Model) PredictPayload2x(raw []byte) Prediction {
	return m.predictPayloadInput(raw, true)
}

// PredictPayloadFast2x applies the same lexical residual without building an explanation.
func (m *Model) PredictPayloadFast2x(raw []byte) Prediction {
	return m.predictPayloadInput(raw, false)
}

func (m *Model) predictWithPayload(rawIn []float32, payload []byte, withExplain, allowCFast bool) Prediction {
	return m.predictPosterior(rawIn, payload, withExplain, allowCFast, nil)
}

// During residual fitting the caller needs the unmodified posterior before any
// policy veto, abstention, or label selection.
func (m *Model) predictPosterior(rawIn []float32, payload []byte, withExplain, allowCFast bool, posterior []float64) Prediction {
	var signal lexicalSignal
	if m.usesOrderedKeys() && len(payload) != 0 && !unavailablePayload(rawIn) {
		signal.keys.Collect(payload)
	}
	return m.predictAcquired(rawIn, m.commitSignal(payload, &signal), withExplain, allowCFast, posterior, nil)
}

func (m *Model) predictAcquired(rawIn []float32, signal *lexicalSignal, withExplain, allowCFast bool, posterior []float64, trace *familyTrace) Prediction {
	if unavailablePayload(rawIn) {
		return unavailablePrediction()
	}
	if m == nil || len(m.Classes) == 0 || len(rawIn) == 0 {
		return Prediction{IsOOD: true, Tier: TierBenign}
	}
	var envBuf [DimPVec4x]float32
	if m.boundedSuppression && m.Space == SpacePayload && applyBoundedSuppressionSlice(envBuf[:], rawIn, m.effectiveDim()) {
		rawIn = envBuf[:minInt(len(rawIn), DimPVec4x)]
	}
	var residual [64]float32
	vectorOnly := signal == nil
	q, builtinLexical := m.lexical.(*quantizedLexical)
	if posterior == nil && !withExplain && allowCFast && m.canFuseFastVerdicts() && (vectorOnly || m.lexical == nil || builtinLexical) {
		d := m.effectiveDim()
		v, tie := m.cFast.runCFusedObserved(rawIn, d, signal, &residual, trace, m.Classes)
		if !tie {
			return m.finishFastVerdict(rawIn, d, v, vectorOnly)
		}
		return m.predictHeadsWithRows(rawIn, &residual, vectorOnly, false, false, nil, headRows{}, trace)
	}
	if !vectorOnly && m.logitFusion && m.DeepV3 != nil && m.DeepV3.OutClasses > 0 && m.DeepV3.Hidden1 > 0 && m.DeepV3.Hidden2 > 0 {
		if builtinLexical {
			keys := signal.keys
			q.add(&keys, &residual, minInt(m.DeepV3.OutClasses, len(m.Classes)))
		} else if m.lexical != nil {
			residual = signal.custom
		}
	}
	return m.predictHeadsWithRows(rawIn, &residual, vectorOnly, withExplain, allowCFast, posterior, headRows{}, trace)
}

// The reference path never needs the original bytes. Preserve vectorOnly
// independently of the residual since a nonempty payload can project to zero.
func (m *Model) predictHeads(rawIn []float32, residual *[64]float32, vectorOnly, withExplain, allowCFast bool, posterior []float64) Prediction {
	return m.predictHeadsWithRows(rawIn, residual, vectorOnly, withExplain, allowCFast, posterior, headRows{}, nil)
}

func (m *Model) predictHeadsWithRows(rawIn []float32, residual *[64]float32, vectorOnly, withExplain, allowCFast bool, posterior []float64, rows headRows, trace *familyTrace) Prediction {
	D := m.effectiveDim()
	numC := len(m.Classes)
	useLogitFusion := m.logitFusion
	mlpTemp := m.MLPTemp
	var vecBias []float32
	if vectorOnly && m.vectorCal != nil {
		mlpTemp = m.vectorCal.Temp
		vecBias = m.vectorCal.Bias
		if m.vectorCal.Arithmetic {
			useLogitFusion = false
		}
	}
	var lexicalAttack float32
	var sRaw [DimPVec4x]float32
	raw := sRaw[:D]
	if len(rawIn) >= D {
		copy(raw, rawIn[:D])
	} else {
		copy(raw, rawIn)
	}
	var sProtoSim [64]float32
	var sBestIdx [64]int
	var sProtoProb [64]float64
	var sFinalScore [64]float64
	var sOrder [64]int

	var protoSim []float32
	var bestProtoIdx []int
	var protoProb []float64
	var finalScore []float64
	var order []int
	if numC <= 64 {
		protoSim = sProtoSim[:numC]
		bestProtoIdx = sBestIdx[:numC]
		protoProb = sProtoProb[:numC]
		finalScore = sFinalScore[:numC]
		order = sOrder[:numC]
	} else {
		protoSim = make([]float32, numC)
		bestProtoIdx = make([]int, numC)
		protoProb = make([]float64, numC)
		finalScore = make([]float64, numC)
		order = make([]int, numC)
	}

	maxSim := float32(-1.0)
	maxProtoClass := 0
	metricMaxSim := float32(-1.0)
	hasV3 := m.DeepV3 != nil && m.DeepV3.OutClasses > 0 && m.DeepV3.Hidden1 > 0 && m.DeepV3.Hidden2 > 0
	hasV2 := !hasV3 && m.MLP != nil && m.MLP.OutClasses > 0 && m.MLP.HiddenDim > 0
	neuralWeight := 0.72
	if hasV3 {
		neuralWeight = 0.78
	}

	// Single-CGO-call C99 -O3 fused fast path (0 heap allocations!)
	if allowCFast && hasCFastNN && m.cFast != nil && numC <= 64 {
		var sBest32 [64]int32
		mlpOut := 0
		if hasV3 {
			mlpOut = minInt(m.DeepV3.OutClasses, numC)
		} else if hasV2 {
			mlpOut = minInt(m.MLP.OutClasses, numC)
		}
		logarithmic := useLogitFusion && hasV3
		maxSim, maxProtoClass, metricMaxSim, _ = m.cFast.runCFusedInfer(
			raw, protoSim, sBest32[:numC], protoProb, finalScore[:mlpOut], vectorOnly, logarithmic,
		)
		for c := range bestProtoIdx {
			bestProtoIdx[c] = int(sBest32[c])
		}
		if logarithmic {
			lexicalAttack = m.fuseLogProbabilities(raw, residual, maxSim, protoProb, finalScore, mlpOut)
			if maxProtoClass >= 0 && maxProtoClass < numC && !(maxProtoClass < mlpOut && m.Classes[maxProtoClass].TrainedMLP) && protoSim[maxProtoClass] >= 0.78 {
				if inc := float64(protoSim[maxProtoClass]); inc > finalScore[maxProtoClass] {
					tot := 1.0 + (inc - finalScore[maxProtoClass])
					finalScore[maxProtoClass] = inc
					for c := 0; c < numC; c++ {
						finalScore[c] /= tot
					}
				}
			}
		} else if mlpOut > 0 {
			protoW := 1.0 - neuralWeight
			var total float64
			for c := 0; c < numC; c++ {
				if c < mlpOut && m.Classes[c].TrainedMLP {
					finalScore[c] = neuralWeight*finalScore[c] + protoW*protoProb[c]
				} else {
					inc := protoProb[c]
					if c == maxProtoClass && protoSim[c] >= 0.78 {
						inc = math.Max(inc, float64(protoSim[c]))
					}
					finalScore[c] = inc
				}
				total += finalScore[c]
			}
			if total > 0 {
				invTot := 1.0 / total
				for c := 0; c < numC; c++ {
					finalScore[c] *= invTot
				}
			}
		} else {
			copy(finalScore, protoProb)
		}
	} else {
		var sUnit [DimPVec4x]float32
		var sX [DimPVec4x]float32
		u := sUnit[:D]
		TierUnitInto(u, raw)

		var sWQ [DimPVec4x]float32
		var activeBlock [4]bool
		activeMask := 0
		numBlocks := minInt(D, len(m.FeatureWeights)) / 64
		var da float64
		for b := 0; b < numBlocks && b < 4; b++ {
			base := b * 64
			if b > 0 {
				var qEnergy float32
				uq := u[base : base+64]
				_ = uq[63]
				for off := 0; off < 64; off += 4 {
					x0, x1, x2, x3 := uq[off], uq[off+1], uq[off+2], uq[off+3]
					qEnergy += x0*x0 + x1*x1 + x2*x2 + x3*x3
				}
				if qEnergy < 1e-10 {
					continue
				}
			}
			activeBlock[b] = true
			activeMask |= 1 << uint(b)
			uq := u[base : base+64]
			fw := m.FeatureWeights[base : base+64]
			wq := sWQ[base : base+64]
			_, _, _ = uq[63], fw[63], wq[63]
			for off := 0; off < 64; off++ {
				a := uq[off]
				wa := fw[off] * a
				wq[off] = wa
				da += float64(wa) * float64(a)
			}
		}

		if m.fastReady && m.totalProtos > 0 && activeMask > 0 && activeMask < 16 && len(m.protoInvNorm[activeMask]) == m.totalProtos {
			totalP := m.totalProtos
			if da >= 1e-12 {
				var scratch [1024]float32
				invDA := float32(1 / math.Sqrt(da))
				norms := m.protoInvNorm[activeMask]
				for c := range protoSim {
					protoSim[c] = -1
				}
				if m.goSphere == nil || !m.routedGoScores(sWQ[:D], activeMask, invDA, protoSim, bestProtoIdx) {
					for start := 0; start < totalP; start += len(scratch) {
						end := min(start+len(scratch), totalP)
						dots := scratch[:end-start]
						clear(dots)
						addPrototypeColumns(dots, sWQ[:D], m.protoColT, totalP, start)
						for c := range protoSim {
							base := m.classProtoOff[c]
							for p := max(start, base); p < min(end, m.classProtoOff[c+1]); p++ {
								sim := dots[p-start] * invDA * norms[p]
								if sim > protoSim[c] {
									protoSim[c] = sim
									bestProtoIdx[c] = p - base
								}
							}
						}
					}
				}
				for c, sim := range protoSim {
					if sim > maxSim {
						maxSim = sim
						maxProtoClass = c
					}
				}

			} else {
				for c := 0; c < numC; c++ {
					protoSim[c] = 0
					bestProtoIdx[c] = 0
				}
				maxSim = 0
			}
		} else {
			for c := range m.Classes {
				ce := &m.Classes[c]
				best := float32(-1.0)
				bIdx := 0
				for pi := range ce.Prototypes {
					p := &ce.Prototypes[pi]
					var sim float32
					if da >= 1e-12 && len(p.UnitCenter) >= numBlocks*64 {
						var num32 float32
						var db float64
						for b := 0; b < numBlocks && b < 4; b++ {
							if !activeBlock[b] {
								continue
							}
							base := b * 64
							wq := sWQ[base : base+64]
							uc := p.UnitCenter[base : base+64]
							_, _ = wq[63], uc[63]
							for off := 0; off < 64; off += 4 {
								num32 += wq[off]*uc[off] + wq[off+1]*uc[off+1] + wq[off+2]*uc[off+2] + wq[off+3]*uc[off+3]
							}
							if p.normReady {
								db += p.blockNormSq[b]
							} else {
								fw := m.FeatureWeights[base : base+64]
								_ = fw[63]
								for off := 0; off < 64; off++ {
									bv := float64(uc[off])
									db += float64(fw[off]) * bv * bv
								}
							}
						}
						denom := math.Sqrt(da * db)
						if denom >= 1e-12 {
							sim = float32(float64(num32) / denom)
						}
					}
					if sim > best {
						best = sim
						bIdx = pi
					}
				}
				protoSim[c] = best
				bestProtoIdx[c] = bIdx
				if best > maxSim {
					maxSim = best
					maxProtoClass = c
				}
			}
		}

		temp := float64(m.ProtoTemp)
		if temp <= 0.01 {
			temp = 0.11
		}
		if numC == 1 {
			protoProb[0] = math.Max(0, (float64(maxSim)-0.55)/0.45)
		} else {
			var sumProto float64
			for c := 0; c < numC; c++ {
				e := math.Exp((float64(protoSim[c]) - float64(maxSim)) / temp)
				protoProb[c] = e
				sumProto += e
			}
			if sumProto > 0 {
				for c := 0; c < numC; c++ {
					protoProb[c] /= sumProto
				}
			}
		}

		if hasV3 {
			mlpOut := minInt(m.DeepV3.OutClasses, numC)
			x := sX[:D]
			prepareMLPInputInto(x, raw, u, m.Space)
			var sLogits [64]float64
			var sMLPProb [64]float64
			var logits, mlpProb []float64
			if mlpOut <= 64 {
				logits = sLogits[:mlpOut]
				mlpProb = sMLPProb[:mlpOut]
			} else {
				logits = make([]float64, mlpOut)
				mlpProb = make([]float64, mlpOut)
			}
			metricMaxSim = m.DeepV3.forwardRows(x, logits, rows)
			if m.TreeV3 != nil {
				usableV3D := m.DeepV3.InputDim
				if usableV3D <= 0 || usableV3D > D {
					usableV3D = D
				}
				m.TreeV3.addLogitsPureGo(x, usableV3D, logits)
			}
			if vecBias != nil {
				for c := 0; c < minInt(mlpOut, len(vecBias)); c++ {
					var oldB float32
					if m.TreeV3 != nil && c < len(m.TreeV3.ClassBias) {
						oldB = m.TreeV3.ClassBias[c]
					}
					logits[c] += float64(vecBias[c] - oldB)
				}
			}
			invMTemp := 1.0
			if mlpTemp > 0.05 {
				invMTemp = 1.0 / float64(mlpTemp)
			}
			maxLogit := -1e30
			for c := 0; c < mlpOut; c++ {
				logits[c] *= invMTemp
				if logits[c] > maxLogit {
					maxLogit = logits[c]
				}
			}
			var sumExp float64
			for c := 0; c < mlpOut; c++ {
				e := math.Exp(logits[c] - maxLogit)
				mlpProb[c] = e
				sumExp += e
			}
			for c := 0; c < mlpOut; c++ {
				mlpProb[c] /= sumExp
			}
			if useLogitFusion {
				copy(finalScore, mlpProb)
				lexicalAttack = m.fuseLogits(raw, residual, maxSim, protoProb, finalScore, mlpOut)
				if maxProtoClass >= 0 && maxProtoClass < numC && !(maxProtoClass < mlpOut && m.Classes[maxProtoClass].TrainedMLP) && protoSim[maxProtoClass] >= 0.78 {
					if inc := float64(protoSim[maxProtoClass]); inc > finalScore[maxProtoClass] {
						tot := 1.0 + (inc - finalScore[maxProtoClass])
						finalScore[maxProtoClass] = inc
						for c := 0; c < numC; c++ {
							finalScore[c] /= tot
						}
					}
				}
			} else {
				protoW := 1.0 - neuralWeight
				var total float64
				for c := 0; c < numC; c++ {
					if c < mlpOut && m.Classes[c].TrainedMLP {
						finalScore[c] = neuralWeight*mlpProb[c] + protoW*protoProb[c]
					} else {
						inc := protoProb[c]
						if c == maxProtoClass && protoSim[c] >= 0.78 {
							inc = math.Max(inc, float64(protoSim[c]))
						}
						finalScore[c] = inc
					}
					total += finalScore[c]
				}
				if total > 0 {
					for c := 0; c < numC; c++ {
						finalScore[c] /= total
					}
				}
			}
		} else if hasV2 {
			mlpOut := minInt(m.MLP.OutClasses, numC)
			mlpInDim := m.MLP.InputDim
			if mlpInDim <= 0 {
				mlpInDim = D
			}
			x := sX[:D]
			prepareMLPInputInto(x, raw, u, m.Space)
			H := m.MLP.HiddenDim
			var sHidden [192]float32
			var hidden []float32
			if H <= len(sHidden) {
				hidden = sHidden[:H]
			} else {
				hidden = make([]float32, H)
			}
			usableD := minInt(D, mlpInDim)
			if len(m.MLP.w1T) >= usableD*H {
				copy(hidden, m.MLP.B1[:H])
				for d := 0; d < usableD; d++ {
					xd := x[d]
					if xd == 0 {
						continue
					}
					col := m.MLP.w1T[d*H : (d+1)*H]
					h := 0
					for ; h+3 < H; h += 4 {
						hidden[h] += xd * col[h]
						hidden[h+1] += xd * col[h+1]
						hidden[h+2] += xd * col[h+2]
						hidden[h+3] += xd * col[h+3]
					}
					for ; h < H; h++ {
						hidden[h] += xd * col[h]
					}
				}
				for h := 0; h < H; h++ {
					if hidden[h] < 0 {
						hidden[h] = 0
					}
				}
			} else {
				for h := 0; h < H; h++ {
					sum := m.MLP.B1[h]
					row := m.MLP.W1[h*mlpInDim : h*mlpInDim+usableD]
					for d := 0; d < usableD; d++ {
						sum += row[d] * x[d]
					}
					if sum > 0 {
						hidden[h] = sum
					}
				}
			}

			var sLogits [64]float64
			var sMLPProb [64]float64
			var logits, mlpProb []float64
			if mlpOut <= 64 {
				logits = sLogits[:mlpOut]
				mlpProb = sMLPProb[:mlpOut]
			} else {
				logits = make([]float64, mlpOut)
				mlpProb = make([]float64, mlpOut)
			}
			invMTemp := 1.0
			if m.MLPTemp > 0.05 {
				invMTemp = 1.0 / float64(m.MLPTemp)
			}
			maxLogit := -1e30
			if len(m.MLP.w2T) >= H*m.MLP.OutClasses && mlpOut <= 64 {
				var sLogits32 [64]float32
				logits32 := sLogits32[:mlpOut]
				copy(logits32, m.MLP.B2[:mlpOut])
				fullC := m.MLP.OutClasses
				for h := 0; h < H; h++ {
					hh := hidden[h]
					if hh <= 0 {
						continue
					}
					col := m.MLP.w2T[h*fullC : h*fullC+mlpOut]
					for c := 0; c < mlpOut; c++ {
						logits32[c] += hh * col[c]
					}
				}
				for c := 0; c < mlpOut; c++ {
					logits[c] = float64(logits32[c])
				}
			} else {
				for c := 0; c < mlpOut; c++ {
					sum := m.MLP.B2[c]
					row := m.MLP.W2[c*H : (c+1)*H]
					for h := 0; h < H; h++ {
						sum += row[h] * hidden[h]
					}
					logits[c] = float64(sum)
				}
			}
			if m.TreeV3 != nil {
				m.TreeV3.addLogitsPureGo(x, usableD, logits)
			}
			for c := 0; c < mlpOut; c++ {
				sc := logits[c] * invMTemp
				logits[c] = sc
				if sc > maxLogit {
					maxLogit = sc
				}
			}
			var sumExp float64
			for c := 0; c < mlpOut; c++ {
				e := math.Exp(logits[c] - maxLogit)
				mlpProb[c] = e
				sumExp += e
			}
			for c := 0; c < mlpOut; c++ {
				mlpProb[c] /= sumExp
			}

			var total float64
			for c := 0; c < numC; c++ {
				if c < mlpOut && m.Classes[c].TrainedMLP {
					finalScore[c] = 0.72*mlpProb[c] + 0.28*protoProb[c]
				} else {
					inc := protoProb[c]
					if c == maxProtoClass && protoSim[c] >= 0.78 {
						inc = math.Max(inc, float64(protoSim[c]))
					}
					finalScore[c] = inc
				}
				total += finalScore[c]
			}
			if total > 0 {
				for c := 0; c < numC; c++ {
					finalScore[c] /= total
				}
			}
		} else {
			copy(finalScore, protoProb)
		}
	}

	if posterior != nil {
		copy(posterior, finalScore)
		return Prediction{ProtoSimilarity: maxSim}
	}
	var atkMass float64
	for c := 0; c < numC; c++ {
		order[c] = c
		if m.Classes[c].Meta.IsAttack {
			atkMass += finalScore[c]
		}
	}
	for i := 1; i < numC; i++ {
		v := order[i]
		sv := finalScore[v]
		j := i - 1
		for j >= 0 && finalScore[order[j]] < sv {
			order[j+1] = order[j]
			j--
		}
		order[j+1] = v
	}

	if allowCFast && hasCFastNN && m.cFast != nil && numC <= 64 && m.nearHeadTie(order, finalScore, atkMass) {
		return m.predictHeadsWithRows(rawIn, residual, vectorOnly, withExplain, false, posterior, headRows{}, trace)
	}
	if trace != nil {
		trace.observePayload(m.Classes, finalScore)
	}
	winIdx := order[0]
	allowlistVetoed := false
	if len(m.Allowlist) > 0 {
		if alCls, alSim, matched := m.matchVerifiedAllowlist(raw); matched {
			wasAtk := m.Classes[winIdx].Meta.IsAttack || atkMass >= 0.50
			allowlistVetoed = wasAtk
			alScore := float64(alSim)
			if alScore > 0.9999 {
				alScore = 0.9999
			}
			rem := 1.0 - alScore
			otherSum := 0.0
			for c := 0; c < numC; c++ {
				if c != alCls {
					otherSum += finalScore[c]
				}
			}
			finalScore[alCls] = alScore
			if otherSum > 1e-12 {
				scale := rem / otherSum
				for c := 0; c < numC; c++ {
					if c != alCls {
						finalScore[c] *= scale
					}
				}
			} else if numC > 1 {
				each := rem / float64(numC-1)
				for c := 0; c < numC; c++ {
					if c != alCls {
						finalScore[c] = each
					}
				}
			}
			if alSim > protoSim[alCls] {
				protoSim[alCls] = alSim
			}
			if alSim > maxSim {
				maxSim = alSim
			}
			atkMass = 0
			for c := 0; c < numC; c++ {
				order[c] = c
				if m.Classes[c].Meta.IsAttack {
					atkMass += finalScore[c]
				}
			}
			for i := 1; i < numC; i++ {
				v := order[i]
				sv := finalScore[v]
				j := i - 1
				for j >= 0 && finalScore[order[j]] < sv {
					order[j+1] = order[j]
					j--
				}
				order[j+1] = v
			}
			winIdx = alCls
		}
	}
	var maxPrim, maxSupp, structAnom float32
	if m.Space == SpacePayload {
		for i := DimPrimSQLDML; i <= DimPrimPromptInj && i < len(raw); i++ {
			if raw[i] > maxPrim {
				maxPrim = raw[i]
			}
		}
		if DimReconScannerSignal < len(raw) && raw[DimReconScannerSignal] > maxPrim {
			maxPrim = raw[DimReconScannerSignal]
		}
		if DimCrawlerBotSignal < len(raw) && raw[DimCrawlerBotSignal] > maxSupp {
			maxSupp = raw[DimCrawlerBotSignal]
		}
		if DimBenignConfigSysSignal < len(raw) && raw[DimBenignConfigSysSignal] > maxSupp {
			maxSupp = raw[DimBenignConfigSysSignal]
		}
		if len(raw) >= DimPVec2x {
			for i := Dim2xSubSQLiUnionStack; i <= Dim2xSubURLAuthorityRisk && i < len(raw); i++ {
				if i <= Dim2xFormatProtoAnomaly || i >= Dim2xMultiPrimConfirm {
					if raw[i] > maxPrim {
						maxPrim = raw[i]
					}
				} else if raw[i] > maxSupp {
					maxSupp = raw[i]
				}
			}
		}
		for _, sd := range [4]int{DimBinaryCtrlRatio, DimQuoteImbalance, DimWeirdWhitespace, DimCommentNullSignal} {
			if sd < len(raw) && raw[sd] > structAnom {
				structAnom = raw[sd]
			}
		}
		if DimNestedEncodeDepth < len(raw) && raw[DimNestedEncodeDepth] >= 0.55 && raw[DimNestedEncodeDepth] > structAnom {
			structAnom = raw[DimNestedEncodeDepth]
		}
	}

	hasDocOrCodeSupp := (DimCrawlerBotSignal < len(raw) && raw[DimCrawlerBotSignal] >= 0.75) ||
		(DimBenignConfigSysSignal < len(raw) && raw[DimBenignConfigSysSignal] >= 0.85) ||
		(len(raw) >= DimPVec2x &&
			(raw[Dim2xSuppressArticleHTML] >= 0.75 || raw[Dim2xSuppressProse] >= 0.85 ||
				raw[Dim2xSuppressMinifiedJS] >= 0.75 || raw[Dim2xSuppressSourceCode] >= 0.75))
	fellBackToBenign := false
	if m.Space == SpacePayload && numC > 1 && m.Classes[winIdx].Meta.IsAttack && m.Classes[winIdx].TrainedMLP {
		noEnc := DimNestedEncodeDepth >= len(raw) || raw[DimNestedEncodeDepth] < 0.35
		if m.preferBenign(useLogitFusion, hasDocOrCodeSupp, maxPrim, structAnom, noEnc, atkMass, lexicalAttack) {
			for _, idx := range order[1:] {
				if !m.Classes[idx].Meta.IsAttack {
					winIdx = idx
					fellBackToBenign = true
					break
				}
			}
		}
	}
	winEntry := m.Classes[winIdx]
	winSim := protoSim[winIdx]

	conf := float32(finalScore[winIdx])
	if fellBackToBenign && 1.0-atkMass > float64(conf) {
		conf = float32(1.0 - atkMass)
	}
	oodFloor := m.OODMinSim
	if oodFloor <= 0 {
		oodFloor = 0.48
	}
	isOOD := maxSim < oodFloor
	if numC == 1 {
		if oodFloor < 0.88 {
			oodFloor = 0.88
		}
		if len(winEntry.Prototypes) == 0 || bestProtoIdx[winIdx] < 0 || bestProtoIdx[winIdx] >= len(winEntry.Prototypes) {
			isOOD = true
			conf = 0
			atkMass = 0
		} else {
			p := winEntry.Prototypes[bestProtoIdx[winIdx]]
			var sketchDot, sA, sB float64
			sketchEnd := SketchDimStart + SketchDimCount
			for i := SketchDimStart; i < sketchEnd && i < len(p.RawMean); i++ {
				a, b := float64(raw[i]), float64(p.RawMean[i])
				sketchDot += a * b
				sA += a * a
				sB += b * b
			}
			sketchSim := 0.0
			if sA > 1e-9 && sB > 1e-9 {
				sketchSim = sketchDot / math.Sqrt(sA*sB)
			}
			if maxSim < oodFloor || sketchSim < 0.45 {
				isOOD = true
			}
			conf = clamp01((float64(maxSim) - 0.70) / 0.30)
			if !isOOD && winEntry.Meta.IsAttack {
				atkMass = float64(conf)
			} else {
				atkMass = 0
			}
		}
	}

	// Open-set abstention ("UnknownUnclassified"): refuse to force-misclassify weird/unclassifiable
	// inputs that sit far from ALL known attack & benign quality centers with zero active exploit primitives!
	abstained := false
	if m.Space == SpacePayload && numC >= 10 && maxPrim < 0.15 && maxSupp < 0.35 {
		if isOOD {
			abstained = true
		} else if winEntry.TrainedMLP && len(raw) >= 7 {
			noMorphAnchor := raw[DimNumericPurity] < 0.45 && raw[DimAlphaIdentPurity] < 0.45 &&
				raw[DimHashLike] < 0.45 && raw[DimB64JWTLike] < 0.45 &&
				raw[DimStructuredLike] < 0.45 && raw[DimURIPathLike] < 0.45 &&
				raw[DimNaturalTextLike] < 0.45
			farMetric := metricMaxSim >= 0 && metricMaxSim < 0.52 && maxSim < 0.75 && conf < 0.58
			farProto := maxSim < 0.64 && conf < 0.56
			if noMorphAnchor && (farProto || farMetric) {
				abstained = true
				isOOD = true
			}
		}
	}

	if isOOD {
		scale := clamp01(float64(maxSim) / float64(oodFloor))
		conf *= scale
		atkMass *= float64(scale)
	}

	var pred Prediction
	if abstained {
		unkMeta := LookupClassMeta(ClassUnknownUnclassified)
		pred = Prediction{
			Label:           unkMeta.Name,
			CNName:          unkMeta.CNName,
			CNDescription:   unkMeta.CNDescription,
			Meta:            unkMeta,
			Confidence:      conf,
			AttackProb:      clamp01(atkMass),
			ProtoSimilarity: maxSim,
			EvaluatedDim:    minInt(len(rawIn), D),
			IsAttack:        false,
			IsOOD:           true,
			Tier:            TierBenign,
		}
	} else {
		isAttack := winEntry.Meta.IsAttack && !isOOD
		atkProb := clamp01(atkMass)
		if m.coherentCalibration {
			atkProb = reconcileCoherentAttackProb(atkMass, isAttack, isOOD)
		}
		pred = Prediction{
			Label:           winEntry.Meta.Name,
			CNName:          winEntry.Meta.CNName,
			CNDescription:   winEntry.Meta.CNDescription,
			Meta:            winEntry.Meta,
			Confidence:      conf,
			AttackProb:      atkProb,
			ProtoSimilarity: winSim,
			EvaluatedDim:    minInt(len(rawIn), D),
			IsAttack:        isAttack,
			IsOOD:           isOOD,
			AllowlistVetoed: allowlistVetoed,
		}
		if isAttack {
			pred.CWE = winEntry.Meta.CWE
			pred.AttackID = winEntry.Meta.AttackID
			pred.AttackTactic = winEntry.Meta.AttackTactic
		}
		pred.Credibility = pred.AlertCredibility()
		pred.Tier = pred.TriageTier()
	}

	if !withExplain {
		return pred
	}

	topN := 3
	if numC < topN {
		topN = numC
	}
	// The two returned slices are independently writable. Cap each at
	// its visible length to preserve append behavior and caller ownership.
	detail := new(struct {
		scores  [3]ClassScore
		drivers [5]DimExplanation
	})
	topK := detail.scores[:topN:topN]
	for i := 0; i < topN; i++ {
		ci := order[i]
		topK[i] = ClassScore{
			Label:      m.Classes[ci].Meta.Name,
			Confidence: float32(finalScore[ci]),
			ProtoSim:   protoSim[ci],
			Meta:       m.Classes[ci].Meta,
		}
	}

	var drivers []DimExplanation
	if len(winEntry.Prototypes) > 0 && bestProtoIdx[winIdx] >= 0 && bestProtoIdx[winIdx] < len(winEntry.Prototypes) {
		p := winEntry.Prototypes[bestProtoIdx[winIdx]]
		drivers = explainDriversInto(raw, p.RawMean, m.FeatureWeights, &detail.drivers)
	}

	pred.TopK = topK
	pred.TopDrivers = drivers
	pred.ExplanationCN = pred.buildExplanationCN()
	return pred
}

func explainDriversInto(rawVec, protoMean, fw []float32, top *[5]DimExplanation) []DimExplanation {
	const topK = 5
	n := minInt(len(rawVec), minInt(len(protoMean), minInt(len(fw), DimPVec4x)))
	cnt := 0
	for i := 0; i < n; i++ {
		sp := allDimSpecs[i]
		if sp.Kind != InterpWhiteBox || rawVec[i] < 0.05 {
			continue
		}
		align := 0.35 + 0.65*protoMean[i]
		contrib := rawVec[i] * align * fw[i]
		if contrib < 0.04 {
			continue
		}
		if cnt == topK && contrib <= top[cnt-1].Contribution {
			continue
		}
		de := DimExplanation{
			Index:        i,
			Tier:         sp.Tier,
			Name:         sp.Name,
			CNName:       sp.CNName,
			Group:        sp.Group,
			Kind:         sp.Kind,
			Value:        rawVec[i],
			Contribution: contrib,
		}
		pos := cnt
		if pos == topK {
			pos = topK - 1
		} else {
			cnt++
		}
		for pos > 0 && top[pos-1].Contribution < contrib {
			top[pos] = top[pos-1]
			pos--
		}
		top[pos] = de
	}
	if cnt == 0 {
		return nil
	}
	return top[:cnt:cnt]
}

// LearnIncremental adds a new class or appends prototypes using 64d PVecs (v1 compatible).
func (m *Model) LearnIncremental(meta ClassMeta, rawVecs []PVec, maxProtos int) error {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = append([]float32(nil), v[:]...)
	}
	return m.LearnIncrementalSlice(meta, slices, maxProtos)
}

// LearnIncrementalSlice adds a new class or appends prototypes using dynamic-dimension vectors
// (automatically adapting each sample to m.InputDim via prefix slice or zero-padding).
func (m *Model) LearnIncrementalSlice(meta ClassMeta, rawVecs [][]float32, maxProtos int) error {
	if len(rawVecs) == 0 {
		return errors.New("secvec: LearnIncremental requires at least 1 vector")
	}
	if meta.Name == "" {
		return errors.New("secvec: ClassMeta.Name must not be empty")
	}
	if meta.Category == "" {
		looked := LookupClassMeta(meta.Name)
		if looked.Category != "custom" {
			meta = looked
		} else if meta.IsAttack {
			meta.Category = "attack"
		} else {
			meta.Category = "custom"
		}
	}
	meta = EnrichClassMeta(meta)
	if maxProtos <= 0 {
		maxProtos = 3
	}
	D := m.effectiveDim()
	adapted := make([][]float32, len(rawVecs))
	for i, rv := range rawVecs {
		buf := make([]float32, D)
		if len(rv) >= D {
			copy(buf, rv[:D])
		} else {
			copy(buf, rv)
		}
		adapted[i] = buf
	}
	protos := buildClassPrototypesSlice(adapted, D, maxProtos, 42)
	for i := range m.Classes {
		if m.Classes[i].Meta.Name == meta.Name {
			combined := append(m.Classes[i].Prototypes, protos...)
			compacted, _ := mergePrototypesOnline(combined, 0.945)
			m.Classes[i].Prototypes = compacted
			m.refreshProtoNormCache()
			return nil
		}
	}
	m.Classes = append(m.Classes, ClassEntry{
		Meta:       meta,
		Prototypes: protos,
		TrainedMLP: false,
	})
	m.refreshProtoNormCache()
	return nil
}

// LearnVerifiedAllowlist registers analyst-verified benign 64d vectors into the online allowlist
// false-positive veto slab (with automatic anti-smuggling differential enforcement).
func (m *Model) LearnVerifiedAllowlist(meta ClassMeta, rawVecs []PVec, maxEntries int) error {
	slices := make([][]float32, len(rawVecs))
	for i := range rawVecs {
		v := rawVecs[i]
		slices[i] = append([]float32(nil), v[:]...)
	}
	return m.LearnVerifiedAllowlistSlice(meta, slices, maxEntries)
}

// LearnVerifiedAllowlistSlice registers analyst-verified benign vectors (64d, 128d, or 256d)
// into Model.Allowlist so matching benign traffic immediately vetoes false-positive neural/tree
// attack verdicts while strictly rejecting any request that introduces elevated exploit primitives,
// breakout characters, length spikes, or 3/4-gram sketch drift (anti-smuggling lock).
func (m *Model) LearnVerifiedAllowlistSlice(meta ClassMeta, rawVecs [][]float32, maxEntries int) error {
	if m == nil {
		return errors.New("secvec: nil model")
	}
	if len(rawVecs) == 0 {
		return errors.New("secvec: LearnVerifiedAllowlist requires at least 1 vector")
	}
	if meta.Name == "" {
		meta = LookupClassMeta(ClassBenignStructured)
	} else if meta.Category == "" {
		looked := LookupClassMeta(meta.Name)
		if looked.Category != "custom" {
			meta = looked
		} else if !meta.IsAttack {
			meta.Category = "custom"
		}
	}
	meta = EnrichClassMeta(meta)
	if meta.IsAttack {
		return fmt.Errorf("secvec: cannot add attack class %q to verified benign allowlist", meta.Name)
	}
	if maxEntries <= 0 {
		maxEntries = 128
	}
	// Ensure target benign class exists in m.Classes and also benefits prototype prior.
	if err := m.LearnIncrementalSlice(meta, rawVecs, 4); err != nil {
		return err
	}
	D := m.effectiveDim()
	for _, rv := range rawVecs {
		rm := make([]float32, D)
		if len(rv) >= D {
			copy(rm, rv[:D])
		} else {
			copy(rm, rv)
		}
		valid := true
		for _, val := range rm {
			if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		uc := make([]float32, D)
		TierUnitInto(uc, rm)
		cand := Prototype{
			UnitCenter: uc,
			RawMean:    rm,
			RadiusP95:  0.02,
			Count:      1,
		}
		merged := false
		for i := range m.Allowlist {
			if m.Allowlist[i].ClassName != meta.Name {
				continue
			}
			ex := &m.Allowlist[i].Prototype
			if protoBlockCosine(ex.UnitCenter, cand.UnitCenter, m.FeatureWeights, D) >= 0.994 &&
				allowlistSmugglingFree(cand.RawMean, ex.RawMean, m.Space) &&
				allowlistSmugglingFree(ex.RawMean, cand.RawMean, m.Space) {
				tot := float32(ex.Count + 1)
				wOld := float32(ex.Count) / tot
				wNew := 1.0 / tot
				for d := 0; d < D; d++ {
					ex.RawMean[d] = ex.RawMean[d]*wOld + cand.RawMean[d]*wNew
				}
				TierUnitInto(ex.UnitCenter, ex.RawMean)
				ex.Count++
				merged = true
				break
			}
		}
		if !merged {
			m.Allowlist = append(m.Allowlist, AllowlistEntry{
				ClassName: meta.Name,
				Prototype: cand,
			})
		}
	}
	if len(m.Allowlist) > maxEntries {
		m.Allowlist = append([]AllowlistEntry(nil), m.Allowlist[len(m.Allowlist)-maxEntries:]...)
	}
	m.refreshProtoNormCache()
	return nil
}

// VerifiedAllowlistCount returns the number of active verified benign allowlist prototypes.
func (m *Model) VerifiedAllowlistCount() int {
	if m == nil {
		return 0
	}
	return len(m.Allowlist)
}

// ClearVerifiedAllowlist removes all verified allowlist prototypes from the Model.
func (m *Model) ClearVerifiedAllowlist() {
	if m == nil || len(m.Allowlist) == 0 {
		return
	}
	m.Allowlist = nil
	m.refreshProtoNormCache()
}

func protoBlockCosine(ua, ub, fw []float32, D int) float32 {
	numBlocks := minInt(D, minInt(len(ua), minInt(len(ub), len(fw)))) / 64
	var num, da, db float64
	for b := 0; b < numBlocks && b < 4; b++ {
		base := b * 64
		var eA, eB float64
		for off := 0; off < 64; off++ {
			a, bv := float64(ua[base+off]), float64(ub[base+off])
			eA += a * a
			eB += bv * bv
		}
		if b > 0 && (eA < 1e-10 || eB < 1e-10) {
			continue
		}
		for off := 0; off < 64; off++ {
			idx := base + off
			w := float64(fw[idx])
			a, bv := float64(ua[idx]), float64(ub[idx])
			num += w * a * bv
			da += w * a * a
			db += w * bv * bv
		}
	}
	denom := math.Sqrt(da * db)
	if denom < 1e-12 {
		return 0
	}
	return float32(num / denom)
}

func (m *Model) matchVerifiedAllowlist(raw []float32) (bestCls int, bestSim float32, matched bool) {
	bestCls = -1
	if m == nil || len(m.Allowlist) == 0 {
		return -1, 0, false
	}
	D := m.effectiveDim()
	if len(raw) < DimPVec || len(m.FeatureWeights) < D {
		return -1, 0, false
	}
	var sUnit [DimPVec4x]float32
	var sWQ [DimPVec4x]float32
	u := sUnit[:D]
	TierUnitInto(u, raw[:D])

	var activeBlock [4]bool
	numBlocks := D / 64
	var da float64
	for b := 0; b < numBlocks && b < 4; b++ {
		base := b * 64
		if b > 0 {
			var qEnergy float32
			uq := u[base : base+64]
			_ = uq[63]
			for off := 0; off < 64; off += 4 {
				x0, x1, x2, x3 := uq[off], uq[off+1], uq[off+2], uq[off+3]
				qEnergy += x0*x0 + x1*x1 + x2*x2 + x3*x3
			}
			if qEnergy < 1e-10 {
				continue
			}
		}
		activeBlock[b] = true
		uq := u[base : base+64]
		fw := m.FeatureWeights[base : base+64]
		wq := sWQ[base : base+64]
		_, _, _ = uq[63], fw[63], wq[63]
		for off := 0; off < 64; off++ {
			a := uq[off]
			wa := fw[off] * a
			wq[off] = wa
			da += float64(wa) * float64(a)
		}
	}
	if da < 1e-12 {
		return -1, 0, false
	}

	thr := m.AllowlistCosThreshold
	if thr <= 0 {
		thr = 0.985
	}

	for i := range m.Allowlist {
		ae := &m.Allowlist[i]
		ci := ae.classIdx
		if ci < 0 || ci >= len(m.Classes) || m.Classes[ci].Meta.IsAttack {
			continue
		}
		p := &ae.Prototype
		if len(p.UnitCenter) < D || len(p.RawMean) < DimPVec {
			continue
		}
		var num32 float32
		var db float64
		for b := 0; b < numBlocks && b < 4; b++ {
			if !activeBlock[b] {
				continue
			}
			base := b * 64
			wq := sWQ[base : base+64]
			uc := p.UnitCenter[base : base+64]
			_, _ = wq[63], uc[63]
			for off := 0; off < 64; off += 4 {
				num32 += wq[off]*uc[off] + wq[off+1]*uc[off+1] + wq[off+2]*uc[off+2] + wq[off+3]*uc[off+3]
			}
			if p.normReady {
				db += p.blockNormSq[b]
			} else {
				fw := m.FeatureWeights[base : base+64]
				_ = fw[63]
				for off := 0; off < 64; off++ {
					bv := float64(uc[off])
					db += float64(fw[off]) * bv * bv
				}
			}
		}
		if db < 1e-12 {
			continue
		}
		sim := float32(float64(num32) / math.Sqrt(da*db))
		if sim < thr || sim <= bestSim {
			continue
		}
		if !allowlistSmugglingFree(raw[:D], p.RawMean, m.Space) {
			continue
		}
		bestSim = sim
		bestCls = ci
		matched = true
	}
	return bestCls, bestSim, matched
}

func allowlistPrimExceeded(cur, base float32) bool {
	margin := float32(0.12)
	if base >= 0.50 {
		margin = 0.08
	}
	return cur > base+margin
}

// allowlistSmugglingFree enforces a 3-layer zero-allocation differential lock:
//  1. Attack primitives ([24..39], 61, 63, [64..75], [82..87], and SpaceFlow compromise dims)
//     must not rise above the verified benign baseline.
//  2. Structural breakout/encoding dims (7, [17..21]), entropy jump (10), and log-length (8)
//     must stay tightly bounded around the baseline.
//  3. Byte 3/4-gram JL sketch ([48..59]) must preserve >= 0.88 cosine coherence with baseline.
func allowlistSmugglingFree(raw, base []float32, space SpaceKind) bool {
	n := minInt(len(raw), len(base))
	if n < DimPVec {
		return false
	}
	for d := DimPrimSQLDML; d <= DimPrimPromptInj; d++ {
		if allowlistPrimExceeded(raw[d], base[d]) {
			return false
		}
	}
	if allowlistPrimExceeded(raw[DimReconScannerSignal], base[DimReconScannerSignal]) ||
		allowlistPrimExceeded(raw[DimEvasionUnicodeSplit], base[DimEvasionUnicodeSplit]) {
		return false
	}
	for _, sd := range [6]int{
		DimBinaryCtrlRatio, DimNestedEncodeDepth, DimQuoteImbalance,
		DimBracketNesting, DimCommentNullSignal, DimWeirdWhitespace,
	} {
		if raw[sd] > base[sd]+0.18 {
			return false
		}
	}
	if raw[DimEntropyJump] > base[DimEntropyJump]+0.22 {
		return false
	}
	lenDiff := raw[DimPayloadLenLog] - base[DimPayloadLenLog]
	if lenDiff < -0.18 || lenDiff > 0.15 {
		return false
	}
	var sDot, sA, sB float64
	sketchEnd := SketchDimStart + SketchDimCount
	for d := SketchDimStart; d < sketchEnd; d++ {
		a, b := float64(raw[d]), float64(base[d])
		sDot += a * b
		sA += a * a
		sB += b * b
	}
	if sB > 1e-9 {
		if sA <= 1e-9 || (sDot/math.Sqrt(sA*sB)) < 0.88 {
			return false
		}
	}
	if n >= DimPVec2x {
		for d := Dim2xSubSQLiUnionStack; d <= Dim2xFormatProtoAnomaly; d++ {
			if allowlistPrimExceeded(raw[d], base[d]) {
				return false
			}
		}
		for d := Dim2xMultiPrimConfirm; d <= Dim2xSubURLAuthorityRisk; d++ {
			if allowlistPrimExceeded(raw[d], base[d]) {
				return false
			}
		}
		if space == SpaceFlow && raw[Dim2xHasHTTPCtx] > 0.5 {
			for _, fd := range [9]int{
				Dim2xHTTPDebugProbe, Dim2xHTTPMaxParamAtk,
				Dim2xHTTPLeakStackSQL, Dim2xHTTPLeakSecret, Dim2xHTTPLeakDirList,
				Dim2xHTTPEchoCmd, Dim2xHTTPCoupling, Dim2xHTTPWAFBypassHdr, Dim2xHTTPWebShellInteract,
			} {
				if allowlistPrimExceeded(raw[fd], base[fd]) {
					return false
				}
			}
		}
	}
	return true
}

// CompactPrototypes performs greedy intra-class self-aggregation across all classes in m,
// merging sibling quality centers whose pairwise block-cosine similarity >= mergeCosSim
// (default 0.945 when <= 0) into sample-weighted centroids and refreshing the fast cache.
// Returns the total number of merged (eliminated) prototypes.
func (m *Model) CompactPrototypes(mergeCosSim float32) int {
	if m == nil || len(m.Classes) == 0 {
		return 0
	}
	if mergeCosSim <= 0 {
		mergeCosSim = 0.945
	}
	totalMerged := 0
	for i := range m.Classes {
		compacted, merged := mergePrototypesOnline(m.Classes[i].Prototypes, mergeCosSim)
		m.Classes[i].Prototypes = compacted
		totalMerged += merged
	}
	if totalMerged > 0 {
		m.refreshProtoNormCache()
	}
	return totalMerged
}

// TotalPrototypes returns the total number of active quality centers across all classes.
func (m *Model) TotalPrototypes() int {
	if m == nil {
		return 0
	}
	total := 0
	for i := range m.Classes {
		total += len(m.Classes[i].Prototypes)
	}
	return total
}

// PrototypeCounts returns the per-class quality center counts after adaptive split & self-aggregation.
func (m *Model) PrototypeCounts() map[string]int {
	out := make(map[string]int, len(m.Classes))
	for i := range m.Classes {
		out[m.Classes[i].Meta.Name] = len(m.Classes[i].Prototypes)
	}
	return out
}

// ==================== Binary (.svmodel v3 + v2/v1 Back-Compat) & JSON ====================

// MarshalBinary encodes the Model into a compact gzip-compressed, SHA-256 verified binary blob
// (format v3 when DeepV3 is present, format v2 otherwise).
func (m *Model) MarshalBinary() ([]byte, error) {
	ver := modelFormatVersionV2
	if (m.DeepV3 != nil && len(m.DeepV3.W1) > 0 && m.DeepV3.OutClasses > 0 && m.DeepV3.Hidden1 > 0 && m.DeepV3.Hidden2 > 0) ||
		(m.TreeV3 != nil && (m.TreeV3.NumTrees > 0 || len(m.TreeV3.ClassBias) > 0)) ||
		len(m.Allowlist) > 0 {
		ver = modelFormatVersionV3
	}
	var payload bytes.Buffer
	gz, err := gzip.NewWriterLevel(&payload, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if err := writeModelPayload(gz, m, ver); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	compressed := payload.Bytes()
	sum := sha256.Sum256(compressed)

	var out bytes.Buffer
	out.Grow(4 + 2 + 32 + len(compressed))
	out.Write(modelMagic[:])
	_ = binary.Write(&out, binary.LittleEndian, ver)
	out.Write(sum[:])
	out.Write(compressed)
	return out.Bytes(), nil
}

// UnmarshalBinary decodes and verifies v3, v2, and legacy v1 .svmodel binary blobs.
func (m *Model) UnmarshalBinary(data []byte) error {
	if len(data) < 4+2+32 {
		return errInvalidModelFile
	}
	if !bytes.Equal(data[:4], modelMagic[:]) {
		return errInvalidModelFile
	}
	ver := binary.LittleEndian.Uint16(data[4:6])
	if ver != modelFormatVersionV1 && ver != modelFormatVersionV2 && ver != modelFormatVersionV3 {
		return fmt.Errorf("secvec: unsupported model version %d", ver)
	}
	var expected [32]byte
	copy(expected[:], data[6:38])
	compressed := data[38:]
	actual := sha256.Sum256(compressed)
	if actual != expected {
		return errors.New("secvec: .svmodel SHA-256 checksum mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return err
	}
	defer gz.Close()
	return readModelPayloadCompat(gz, m, ver)
}

// SaveFile writes the Model in compact .svmodel (v2/v3) binary format to path.
func (m *Model) SaveFile(path string) error {
	b, err := m.MarshalBinary()
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

// LoadModel loads a Model from a .svmodel (v1, v2, or v3) or JSON file on disk.
func LoadModel(path string) (*Model, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeModel(b)
}

// DecodeModel decodes a Model from .svmodel bytes (v1/v2/v3) or JSON bytes.
func DecodeModel(b []byte) (*Model, error) {
	var m Model
	trim := bytes.TrimSpace(b)
	if len(trim) > 0 && trim[0] == '{' {
		if err := json.Unmarshal(trim, &m); err != nil {
			return nil, err
		}
		if m.InputDim == 0 {
			m.InputDim = len(m.FeatureWeights)
			if m.InputDim == 0 {
				m.InputDim = DimPVec
			}
		}
		for i := range m.Classes {
			m.Classes[i].Meta = EnrichClassMeta(m.Classes[i].Meta)
		}
		if err := validateDecodedModel(&m); err != nil {
			return nil, err
		}
		m.refreshProtoNormCache()
		return &m, nil
	}
	if err := m.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	if err := validateDecodedModel(&m); err != nil {
		return nil, err
	}
	m.refreshProtoNormCache()
	return &m, nil
}

// SaveJSON writes the Model as human-inspectable indented JSON.
func (m *Model) SaveJSON(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

func (c *neuralCalibration) clone() *neuralCalibration {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Bias = append([]float32(nil), c.Bias...)
	return &cp
}

type neuralCalibration struct {
	Arithmetic bool      `json:"frozen_arithmetic,omitempty"`
	Temp       float32   `json:"temp"`
	Bias       []float32 `json:"bias"`
}

type modelExtensionHeader struct {
	VectorCal           *neuralCalibration `json:"vector_calibration,omitempty"`
	PrefixVectorCal     *neuralCalibration `json:"downgrade64_vector_calibration,omitempty"`
	DowngradeTemp       float32            `json:"downgrade64_mlp_temp,omitempty"`
	DowngradeBias       []float32          `json:"downgrade64_class_bias,omitempty"`
	DampLexical         bool               `json:"suppressor_gated_lexical,omitempty"`
	PrefixTemp          float32            `json:"prefix64_temperature,omitempty"`
	PrefixBias          []float32          `json:"prefix64_bias,omitempty"`
	LogitFusion         bool               `json:"logit_fusion,omitempty"`
	BoundedSuppression  bool               `json:"bounded_suppression,omitempty"`
	CoherentCalibration bool               `json:"coherent_calibration,omitempty"`
	LexicalClasses      int                `json:"lexical_classes,omitempty"`
	LexicalScale        float32            `json:"lexical_scale,omitempty"`
}

func (m *Model) extensionHeader() (modelExtensionHeader, *quantizedLexical, error) {
	h := modelExtensionHeader{
		VectorCal:           m.vectorCal,
		PrefixVectorCal:     m.prefixVectorCal,
		DampLexical:         m.dampLexical,
		PrefixTemp:          m.prefixTemp,
		PrefixBias:          m.prefixBias,
		LogitFusion:         m.logitFusion,
		BoundedSuppression:  m.boundedSuppression,
		CoherentCalibration: m.coherentCalibration,
	}
	if m.dampLexical {
		h.DowngradeTemp, h.DowngradeBias = h.PrefixTemp, h.PrefixBias
		h.PrefixTemp, h.PrefixBias = 0, nil
	}
	if m.lexical == nil {
		return h, nil, nil
	}
	lex, ok := m.lexical.(*quantizedLexical)
	if !ok {
		return h, nil, errors.New("secvec: custom lexical projector has no serialized representation")
	}
	h.LexicalClasses, h.LexicalScale = lex.classes, lex.scale
	return h, lex, nil
}

func (m *Model) applyExtensionHeader(hdr modelExtensionHeader, ver uint16) error {
	if hdr.DampLexical && !hdr.LogitFusion {
		return errInvalidModelFile
	}
	if hdr.DowngradeTemp != 0 || len(hdr.DowngradeBias) > 0 {
		if hdr.PrefixTemp != 0 || len(hdr.PrefixBias) > 0 {
			return errInvalidModelFile
		}
		hdr.PrefixTemp, hdr.PrefixBias = hdr.DowngradeTemp, hdr.DowngradeBias
	}
	if hdr.PrefixTemp != 0 || len(hdr.PrefixBias) != 0 {
		if !hdr.LogitFusion || m.DeepV3 == nil || !finiteFloat32(hdr.PrefixTemp) || hdr.PrefixTemp <= 0 || len(hdr.PrefixBias) != m.DeepV3.OutClasses || !finiteFloat32Slice(hdr.PrefixBias) {
			return errInvalidModelFile
		}
	}
	for _, cal := range []*neuralCalibration{hdr.VectorCal, hdr.PrefixVectorCal} {
		if cal != nil && (!hdr.LogitFusion || m.DeepV3 == nil || !finiteFloat32(cal.Temp) || cal.Temp <= 0 || len(cal.Bias) != m.DeepV3.OutClasses || !finiteFloat32Slice(cal.Bias)) {
			return errInvalidModelFile
		}
	}
	m.vectorCal, m.prefixVectorCal = hdr.VectorCal, hdr.PrefixVectorCal
	m.prefixTemp, m.prefixBias = hdr.PrefixTemp, hdr.PrefixBias
	m.logitFusion = hdr.LogitFusion
	m.dampLexical = hdr.DampLexical
	m.boundedSuppression = hdr.BoundedSuppression
	m.coherentCalibration = hdr.CoherentCalibration
	m.lexical = nil
	if m.logitFusion && (ver != modelFormatVersionV3 || m.DeepV3 == nil || m.DeepV3.OutClasses > 64 || m.Space != SpacePayload) {
		return errInvalidModelFile
	}
	if hdr.LexicalClasses != 0 {
		n := hdr.LexicalClasses
		if !m.logitFusion || n < 1 || n > 64 || n > len(m.Classes) || !finiteFloat32(hdr.LexicalScale) || hdr.LexicalScale <= 0 {
			return errInvalidModelFile
		}
	}
	return nil
}

// modelJSONFields exposes the original JSON fields without invoking the codec recursively.
type modelJSONFields Model
type extendedModelJSON struct {
	*modelJSONFields
	modelExtensionHeader
	LexicalWeights []int8 `json:"lexical_weights,omitempty"`
}

func (m Model) MarshalJSON() ([]byte, error) {
	hdr, lex, err := m.extensionHeader()
	if err != nil {
		return nil, err
	}
	w := extendedModelJSON{modelJSONFields: (*modelJSONFields)(&m), modelExtensionHeader: hdr}
	if lex != nil {
		w.LexicalWeights = lex.weights
	}
	return json.Marshal(w)
}

func (m *Model) UnmarshalJSON(data []byte) error {
	var tmp Model
	w := extendedModelJSON{modelJSONFields: (*modelJSONFields)(&tmp)}
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	if err := tmp.applyExtensionHeader(w.modelExtensionHeader, modelFormatVersionV3); err != nil {
		return err
	}
	if len(w.LexicalWeights) != w.LexicalClasses*lexicalBuckets {
		return errInvalidModelFile
	}
	if w.LexicalClasses != 0 {
		lex := &quantizedLexical{classes: w.LexicalClasses, scale: w.LexicalScale, weights: w.LexicalWeights}
		lex.indexRows()
		tmp.lexical = lex
	}
	*m = tmp
	return nil
}

type modelHeaderJSON struct {
	modelExtensionHeader
	Version         string          `json:"version"`
	Space           SpaceKind       `json:"space"`
	InputDim        int             `json:"input_dim"`
	OODMinSim       float32         `json:"ood_min_sim"`
	ProtoTemp       float32         `json:"proto_temp"`
	MLPTemp         float32         `json:"mlp_temp,omitempty"`
	HasMLP          bool            `json:"has_mlp"`
	HiddenDim       int             `json:"hidden_dim"`
	OutClasses      int             `json:"out_classes"`
	HasDeepV3       bool            `json:"has_deep_v3,omitempty"`
	V3InputDim      int             `json:"v3_input_dim,omitempty"`
	V3CrossRank     int             `json:"v3_cross_rank,omitempty"`
	V3Hidden1       int             `json:"v3_hidden1,omitempty"`
	V3Hidden2       int             `json:"v3_hidden2,omitempty"`
	V3OutClasses    int             `json:"v3_out_classes,omitempty"`
	V3SubCenters    int             `json:"v3_sub_centers,omitempty"`
	V3CosScale      float32         `json:"v3_cos_scale,omitempty"`
	V3CosAlpha      float32         `json:"v3_cos_alpha,omitempty"`
	HasTreeV3       bool            `json:"has_tree_v3,omitempty"`
	TreeCount       int             `json:"tree_count,omitempty"`
	TreeDepth       int             `json:"tree_depth,omitempty"`
	TreeClasses     int             `json:"tree_classes,omitempty"`
	HasTreeBias     bool            `json:"has_tree_bias,omitempty"`
	AllowlistCosThr float32         `json:"allowlist_cos_thr,omitempty"`
	Allowlist       []allowlistWire `json:"allowlist,omitempty"`
	Classes         []classWire     `json:"classes"`
}

type allowlistWire struct {
	ClassName string  `json:"class_name"`
	Count     int     `json:"count"`
	Radius    float32 `json:"radius"`
}

type classWire struct {
	Meta       ClassMeta `json:"meta"`
	TrainedMLP bool      `json:"trained_mlp"`
	NumProtos  int       `json:"num_protos"`
	Counts     []int     `json:"counts"`
	Radii      []float32 `json:"radii"`
}

func writeModelPayload(w io.Writer, m *Model, ver uint16) error {
	D := m.effectiveDim()
	verStr := "2.0"
	if ver == modelFormatVersionV3 {
		verStr = "3.0"
	}
	hdr := modelHeaderJSON{
		Version:   verStr,
		Space:     m.Space,
		InputDim:  D,
		OODMinSim: m.OODMinSim,
		ProtoTemp: m.ProtoTemp,
		MLPTemp:   m.MLPTemp,
		Classes:   make([]classWire, len(m.Classes)),
	}
	ext, lex, err := m.extensionHeader()
	if err != nil {
		return err
	}
	hdr.modelExtensionHeader = ext
	if m.MLP != nil && len(m.MLP.W1) > 0 {
		hdr.HasMLP = true
		hdr.HiddenDim = m.MLP.HiddenDim
		hdr.OutClasses = m.MLP.OutClasses
	}
	if ver == modelFormatVersionV3 && m.DeepV3 != nil && len(m.DeepV3.W1) > 0 {
		v3 := m.DeepV3
		v3InD := v3.InputDim
		if v3InD <= 0 {
			v3InD = D
		}
		hdr.HasDeepV3 = true
		hdr.V3InputDim = v3InD
		hdr.V3CrossRank = v3.CrossRank
		hdr.V3Hidden1 = v3.Hidden1
		hdr.V3Hidden2 = v3.Hidden2
		hdr.V3OutClasses = v3.OutClasses
		hdr.V3SubCenters = v3.SubCenters
		hdr.V3CosScale = v3.CosScale
		hdr.V3CosAlpha = v3.CosAlpha
	}
	if ver == modelFormatVersionV3 && m.TreeV3 != nil && m.TreeV3.OutClasses > 0 {
		tr := m.TreeV3
		hasForest := tr.NumTrees > 0 && tr.Depth > 0 && tr.Depth <= 10 &&
			len(tr.FeatIdx) >= tr.NumTrees*tr.Depth &&
			len(tr.Thresholds) >= tr.NumTrees*tr.Depth &&
			len(tr.LeafValues) >= tr.NumTrees*(1<<uint(tr.Depth))*tr.OutClasses
		hasBias := len(tr.ClassBias) >= tr.OutClasses
		if hasForest || hasBias {
			hdr.HasTreeV3 = true
			hdr.TreeClasses = tr.OutClasses
			if hasForest {
				hdr.TreeCount = tr.NumTrees
				hdr.TreeDepth = tr.Depth
			}
			hdr.HasTreeBias = hasBias
		}
	}
	for i, c := range m.Classes {
		cw := classWire{
			Meta:       EnrichClassMeta(c.Meta),
			TrainedMLP: c.TrainedMLP,
			NumProtos:  len(c.Prototypes),
			Counts:     make([]int, len(c.Prototypes)),
			Radii:      make([]float32, len(c.Prototypes)),
		}
		for pi, p := range c.Prototypes {
			cw.Counts[pi] = p.Count
			cw.Radii[pi] = p.RadiusP95
		}
		hdr.Classes[i] = cw
	}
	if ver == modelFormatVersionV3 && len(m.Allowlist) > 0 {
		hdr.AllowlistCosThr = m.AllowlistCosThreshold
		hdr.Allowlist = make([]allowlistWire, len(m.Allowlist))
		for i, ae := range m.Allowlist {
			hdr.Allowlist[i] = allowlistWire{
				ClassName: ae.ClassName,
				Count:     ae.Prototype.Count,
				Radius:    ae.Prototype.RadiusP95,
			}
		}
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(hb))); err != nil {
		return err
	}
	if _, err := w.Write(hb); err != nil {
		return err
	}

	fw := m.FeatureWeights
	if len(fw) < D {
		fwPad := make([]float32, D)
		copy(fwPad, fw)
		fw = fwPad
	}
	if err := binary.Write(w, binary.LittleEndian, fw[:D]); err != nil {
		return err
	}
	for _, c := range m.Classes {
		for _, p := range c.Prototypes {
			if err := binary.Write(w, binary.LittleEndian, p.UnitCenter[:D]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, p.RawMean[:D]); err != nil {
				return err
			}
		}
	}
	if hdr.HasMLP {
		if err := binary.Write(w, binary.LittleEndian, m.MLP.W1[:hdr.HiddenDim*D]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.B1[:hdr.HiddenDim]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.W2[:hdr.OutClasses*hdr.HiddenDim]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, m.MLP.B2[:hdr.OutClasses]); err != nil {
			return err
		}
	}
	if hdr.HasDeepV3 {
		v3 := m.DeepV3
		inD := hdr.V3InputDim
		R := hdr.V3CrossRank
		H1 := hdr.V3Hidden1
		H2 := hdr.V3Hidden2
		C := hdr.V3OutClasses
		SubK := hdr.V3SubCenters
		if R > 0 {
			if err := binary.Write(w, binary.LittleEndian, v3.CrossV[:R*inD]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, v3.CrossU[:inD*R]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, v3.CrossB[:inD]); err != nil {
				return err
			}
		}
		if err := binary.Write(w, binary.LittleEndian, v3.W1[:H1*inD]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, v3.B1[:H1]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, v3.W2[:H2*H1]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, v3.B2[:H2]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, v3.W3[:C*H2]); err != nil {
			return err
		}
		if err := binary.Write(w, binary.LittleEndian, v3.B3[:C]); err != nil {
			return err
		}
		if SubK > 0 {
			if err := binary.Write(w, binary.LittleEndian, v3.SubUnit[:C*SubK*H2]); err != nil {
				return err
			}
		}
	}
	if hdr.HasTreeV3 {
		tr := m.TreeV3
		if hdr.TreeCount > 0 && hdr.TreeDepth > 0 {
			nSplits := hdr.TreeCount * hdr.TreeDepth
			nLeaves := (1 << uint(hdr.TreeDepth)) * hdr.TreeCount * hdr.TreeClasses
			if err := binary.Write(w, binary.LittleEndian, tr.FeatIdx[:nSplits]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, tr.Thresholds[:nSplits]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, tr.LeafValues[:nLeaves]); err != nil {
				return err
			}
		}
		if hdr.HasTreeBias {
			if err := binary.Write(w, binary.LittleEndian, tr.ClassBias[:hdr.TreeClasses]); err != nil {
				return err
			}
		}
	}
	if len(hdr.Allowlist) > 0 {
		for _, ae := range m.Allowlist {
			uc := ae.Prototype.UnitCenter
			if len(uc) < D {
				pad := make([]float32, D)
				copy(pad, uc)
				uc = pad
			}
			rm := ae.Prototype.RawMean
			if len(rm) < D {
				pad := make([]float32, D)
				copy(pad, rm)
				rm = pad
			}
			if err := binary.Write(w, binary.LittleEndian, uc[:D]); err != nil {
				return err
			}
			if err := binary.Write(w, binary.LittleEndian, rm[:D]); err != nil {
				return err
			}
		}
	}
	if lex != nil {
		return binary.Write(w, binary.LittleEndian, lex.weights)
	}
	return nil
}

func readModelPayloadCompat(r io.Reader, m *Model, ver uint16) error {
	var hLen uint32
	if err := binary.Read(r, binary.LittleEndian, &hLen); err != nil {
		return err
	}
	if hLen > 16*1024*1024 {
		return errInvalidModelFile
	}
	hb := make([]byte, hLen)
	if _, err := io.ReadFull(r, hb); err != nil {
		return err
	}
	var hdr modelHeaderJSON
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return err
	}
	D := hdr.InputDim
	if ver == modelFormatVersionV1 || D == 0 {
		D = DimPVec
	}
	if !ValidInputDim(D) {
		return fmt.Errorf("secvec: invalid InputDim %d in model header", D)
	}
	if len(hdr.Classes) > 256 || len(hdr.Allowlist) > 4096 {
		return errInvalidModelFile
	}

	m.Version = hdr.Version
	m.Space = hdr.Space
	m.InputDim = D
	m.OODMinSim = hdr.OODMinSim
	m.ProtoTemp = hdr.ProtoTemp
	m.MLPTemp = hdr.MLPTemp
	if m.MLPTemp <= 0 {
		m.MLPTemp = 1.0
	}
	m.AllowlistCosThreshold = hdr.AllowlistCosThr

	m.FeatureWeights = make([]float32, D)
	if err := binary.Read(r, binary.LittleEndian, m.FeatureWeights); err != nil {
		return err
	}
	m.Classes = make([]ClassEntry, len(hdr.Classes))
	totalProtos := 0
	for i, cw := range hdr.Classes {
		if cw.NumProtos < 0 || cw.NumProtos > 4096 || len(cw.Counts) != cw.NumProtos || len(cw.Radii) != cw.NumProtos {
			return errInvalidModelFile
		}
		totalProtos += cw.NumProtos
		if totalProtos > 32768 {
			return errInvalidModelFile
		}
		ce := ClassEntry{
			Meta:       EnrichClassMeta(cw.Meta),
			TrainedMLP: cw.TrainedMLP,
			Prototypes: make([]Prototype, cw.NumProtos),
		}
		for pi := 0; pi < cw.NumProtos; pi++ {
			uc := make([]float32, D)
			rm := make([]float32, D)
			if err := binary.Read(r, binary.LittleEndian, uc); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, rm); err != nil {
				return err
			}
			ce.Prototypes[pi] = Prototype{
				UnitCenter: uc,
				RawMean:    rm,
				Count:      cw.Counts[pi],
				RadiusP95:  cw.Radii[pi],
			}
		}
		m.Classes[i] = ce
	}
	if hdr.HasMLP {
		H, C := hdr.HiddenDim, hdr.OutClasses
		if H <= 0 || H > 1024 || C <= 0 || C > 256 {
			return errInvalidModelFile
		}
		mlp := &mlpWeights{
			InputDim:   D,
			HiddenDim:  H,
			OutClasses: C,
			W1:         make([]float32, H*D),
			B1:         make([]float32, H),
			W2:         make([]float32, C*H),
			B2:         make([]float32, C),
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.W1); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.B1); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.W2); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, mlp.B2); err != nil {
			return err
		}
		m.MLP = mlp
	} else {
		m.MLP = nil
	}
	if hdr.HasDeepV3 {
		inD := hdr.V3InputDim
		if inD <= 0 {
			inD = D
		}
		R := hdr.V3CrossRank
		H1 := hdr.V3Hidden1
		H2 := hdr.V3Hidden2
		C := hdr.V3OutClasses
		SubK := hdr.V3SubCenters
		if H1 <= 0 || H1 > 192 || H2 <= 0 || H2 > 128 || C <= 0 || C > 256 || R < 0 || R > 32 || SubK < 0 || SubK > 32 || !ValidInputDim(inD) {
			return errInvalidModelFile
		}
		v3 := &deepHeadV3{
			InputDim:   inD,
			CrossRank:  R,
			Hidden1:    H1,
			Hidden2:    H2,
			OutClasses: C,
			SubCenters: SubK,
			CosScale:   hdr.V3CosScale,
			CosAlpha:   hdr.V3CosAlpha,
			W1:         make([]float32, H1*inD),
			B1:         make([]float32, H1),
			W2:         make([]float32, H2*H1),
			B2:         make([]float32, H2),
			W3:         make([]float32, C*H2),
			B3:         make([]float32, C),
		}
		if R > 0 {
			v3.CrossV = make([]float32, R*inD)
			v3.CrossU = make([]float32, inD*R)
			v3.CrossB = make([]float32, inD)
			if err := binary.Read(r, binary.LittleEndian, v3.CrossV); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, v3.CrossU); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, v3.CrossB); err != nil {
				return err
			}
		}
		if err := binary.Read(r, binary.LittleEndian, v3.W1); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, v3.B1); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, v3.W2); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, v3.B2); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, v3.W3); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, v3.B3); err != nil {
			return err
		}
		if SubK > 0 {
			v3.SubUnit = make([]float32, C*SubK*H2)
			if err := binary.Read(r, binary.LittleEndian, v3.SubUnit); err != nil {
				return err
			}
		}
		m.DeepV3 = v3
	} else {
		m.DeepV3 = nil
	}
	if hdr.HasTreeV3 {
		if hdr.TreeClasses <= 0 || hdr.TreeClasses > 256 || hdr.TreeCount < 0 || hdr.TreeCount > 1024 || hdr.TreeDepth < 0 || hdr.TreeDepth > 10 {
			return errInvalidModelFile
		}
		tr := &obliviousForestV3{
			NumTrees:   hdr.TreeCount,
			Depth:      hdr.TreeDepth,
			OutClasses: hdr.TreeClasses,
		}
		if hdr.TreeCount > 0 && hdr.TreeDepth > 0 {
			nSplits := hdr.TreeCount * hdr.TreeDepth
			nLeaves := (1 << uint(hdr.TreeDepth)) * hdr.TreeCount * hdr.TreeClasses
			tr.FeatIdx = make([]uint16, nSplits)
			tr.Thresholds = make([]float32, nSplits)
			tr.LeafValues = make([]float32, nLeaves)
			if err := binary.Read(r, binary.LittleEndian, tr.FeatIdx); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, tr.Thresholds); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, tr.LeafValues); err != nil {
				return err
			}
		}
		if hdr.HasTreeBias {
			tr.ClassBias = make([]float32, hdr.TreeClasses)
			if err := binary.Read(r, binary.LittleEndian, tr.ClassBias); err != nil {
				return err
			}
		}
		m.TreeV3 = tr
	} else {
		m.TreeV3 = nil
	}
	if len(hdr.Allowlist) > 0 {
		m.Allowlist = make([]AllowlistEntry, len(hdr.Allowlist))
		for i, aw := range hdr.Allowlist {
			uc := make([]float32, D)
			rm := make([]float32, D)
			if err := binary.Read(r, binary.LittleEndian, uc); err != nil {
				return err
			}
			if err := binary.Read(r, binary.LittleEndian, rm); err != nil {
				return err
			}
			m.Allowlist[i] = AllowlistEntry{
				ClassName: aw.ClassName,
				Prototype: Prototype{
					UnitCenter: uc,
					RawMean:    rm,
					Count:      aw.Count,
					RadiusP95:  aw.Radius,
				},
			}
		}
	} else {
		m.Allowlist = nil
	}
	if err := m.applyExtensionHeader(hdr.modelExtensionHeader, ver); err != nil {
		return err
	}
	if hdr.LexicalClasses != 0 {
		lex := &quantizedLexical{classes: hdr.LexicalClasses, scale: hdr.LexicalScale, weights: make([]int8, hdr.LexicalClasses*lexicalBuckets)}
		if err := binary.Read(r, binary.LittleEndian, lex.weights); err != nil {
			return err
		}
		lex.indexRows()
		m.lexical = lex
	}
	return validateDecodedModel(m)
}

func finiteFloat32(v float32) bool {
	return !math.IsNaN(float64(v)) && !math.IsInf(float64(v), 0)
}

func finiteFloat32Slice(xs []float32) bool {
	for _, v := range xs {
		if !finiteFloat32(v) {
			return false
		}
	}
	return true
}

// A file containing only finite values can still overflow the float32
// prototype dot before either inverse norm is applied. Each query block has
// unit norm or zero, so Cauchy-Schwarz bounds its contribution by ||w*p||.
// Check once at load time, using float64 even for the largest float32 inputs.
func validDecodedPrototype(p *Prototype, weights []float32) bool {
	if len(p.UnitCenter) != len(weights) || len(p.RawMean) != len(weights) ||
		!finiteFloat32(p.RadiusP95) || !finiteFloat32Slice(p.RawMean) {
		return false
	}
	// Leave room for block normalization, products and at most 256 additions
	// on either the fused or the unfused scoring path.
	const limit = math.MaxFloat32 * (1 - 4*DimPVec4x*0x1p-23)
	var dotBound, blockSq, normSq float64
	signed := false
	for i, x := range p.UnitCenter {
		w, v := float64(weights[i]), float64(x)
		if !finiteFloat32(x) || math.Abs(w) > limit {
			return false
		}
		signed = signed || w < 0
		term := w * v
		blockSq += term * term
		normSq += w * v * v
		if (i+1)%DimPVec == 0 {
			dotBound += math.Sqrt(blockSq)
			blockSq = 0
		}
	}
	if signed {
		// Signed weights need not define a norm. Both inverse factors are
		// capped at 1e6 by the 1e-12 cutoff in the prediction paths.
		return dotBound <= limit/1e12
	}
	// Dividing by the weighted query norm bounds the intermediate by the
	// weighted prototype norm. The final normalized cosine is at most one.
	return dotBound <= limit && normSq <= limit*limit
}

func validateDecodedModel(m *Model) error {
	if m == nil {
		return errInvalidModelFile
	}
	D := m.InputDim
	if !ValidInputDim(D) {
		return fmt.Errorf("secvec: invalid InputDim %d", D)
	}
	if !finiteFloat32(m.OODMinSim) || !finiteFloat32(m.ProtoTemp) || !finiteFloat32(m.MLPTemp) || !finiteFloat32(m.AllowlistCosThreshold) {
		return errInvalidModelFile
	}
	if len(m.FeatureWeights) == 0 {
		m.FeatureWeights = make([]float32, D)
		for i := range m.FeatureWeights {
			m.FeatureWeights[i] = 1.0
		}
	} else if len(m.FeatureWeights) != D || !finiteFloat32Slice(m.FeatureWeights) {
		return errInvalidModelFile
	}
	if len(m.Classes) > 256 || len(m.Allowlist) > 4096 {
		return errInvalidModelFile
	}
	for i := range m.Classes {
		if len(m.Classes[i].Prototypes) > 4096 {
			return errInvalidModelFile
		}
		for pi := range m.Classes[i].Prototypes {
			p := &m.Classes[i].Prototypes[pi]
			if !validDecodedPrototype(p, m.FeatureWeights) {
				return errInvalidModelFile
			}
		}
	}
	for i := range m.Allowlist {
		p := &m.Allowlist[i].Prototype
		if !validDecodedPrototype(p, m.FeatureWeights) {
			return errInvalidModelFile
		}
	}
	if m.MLP != nil {
		inD := m.MLP.InputDim
		if inD == 0 {
			inD = D
			m.MLP.InputDim = D
		}
		H, C := m.MLP.HiddenDim, m.MLP.OutClasses
		if !ValidInputDim(inD) || H <= 0 || H > 1024 || C <= 0 || C > 256 ||
			len(m.MLP.W1) != H*inD || len(m.MLP.B1) != H ||
			len(m.MLP.W2) != C*H || len(m.MLP.B2) != C ||
			!finiteFloat32Slice(m.MLP.W1) || !finiteFloat32Slice(m.MLP.B1) ||
			!finiteFloat32Slice(m.MLP.W2) || !finiteFloat32Slice(m.MLP.B2) {
			return errInvalidModelFile
		}
	}
	if m.DeepV3 != nil {
		v3 := m.DeepV3
		inD := v3.InputDim
		if inD == 0 {
			inD = D
			v3.InputDim = D
		}
		R, H1, H2, C, SubK := v3.CrossRank, v3.Hidden1, v3.Hidden2, v3.OutClasses, v3.SubCenters
		if !ValidInputDim(inD) || H1 <= 0 || H1 > 192 || H2 <= 0 || H2 > 128 || C <= 0 || C > 256 ||
			R < 0 || R > 32 || SubK < 0 || SubK > 32 ||
			!finiteFloat32(v3.CosScale) || !finiteFloat32(v3.CosAlpha) ||
			len(v3.W1) != H1*inD || len(v3.B1) != H1 ||
			len(v3.W2) != H2*H1 || len(v3.B2) != H2 ||
			len(v3.W3) != C*H2 || len(v3.B3) != C ||
			!finiteFloat32Slice(v3.W1) || !finiteFloat32Slice(v3.B1) ||
			!finiteFloat32Slice(v3.W2) || !finiteFloat32Slice(v3.B2) ||
			!finiteFloat32Slice(v3.W3) || !finiteFloat32Slice(v3.B3) {
			return errInvalidModelFile
		}
		if R > 0 {
			if len(v3.CrossV) != R*inD || len(v3.CrossU) != inD*R || len(v3.CrossB) != inD ||
				!finiteFloat32Slice(v3.CrossV) || !finiteFloat32Slice(v3.CrossU) || !finiteFloat32Slice(v3.CrossB) {
				return errInvalidModelFile
			}
		}
		if SubK > 0 && len(v3.SubUnit) > 0 {
			if len(v3.SubUnit) != C*SubK*H2 || !finiteFloat32Slice(v3.SubUnit) {
				return errInvalidModelFile
			}
		}
	}
	if m.TreeV3 != nil {
		tr := m.TreeV3
		if tr.OutClasses <= 0 || tr.OutClasses > 256 || tr.NumTrees < 0 || tr.NumTrees > 1024 || tr.Depth < 0 || tr.Depth > 10 {
			return errInvalidModelFile
		}
		if tr.NumTrees > 0 && tr.Depth > 0 {
			nSplits := tr.NumTrees * tr.Depth
			nLeaves := (1 << uint(tr.Depth)) * tr.NumTrees * tr.OutClasses
			if len(tr.FeatIdx) != nSplits || len(tr.Thresholds) != nSplits || len(tr.LeafValues) != nLeaves ||
				!finiteFloat32Slice(tr.Thresholds) || !finiteFloat32Slice(tr.LeafValues) {
				return errInvalidModelFile
			}
			for _, fi := range tr.FeatIdx {
				if int(fi) >= D {
					return errInvalidModelFile
				}
			}
		}
		if len(tr.ClassBias) > 0 {
			if len(tr.ClassBias) < tr.OutClasses || !finiteFloat32Slice(tr.ClassBias) {
				return errInvalidModelFile
			}
		}
	}
	return nil
}
