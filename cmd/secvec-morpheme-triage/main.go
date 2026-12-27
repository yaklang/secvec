// Command secvec-morpheme-triage provides a white-box X-ray and 4-step FP/FN
// triage scaffold over SecVec's baseline payload/HTTP pipeline and the
// experimental streaming morpheme kernel (github.com/yaklang/secvec/morpheme).
//
// It classifies any false negative (FN), false positive (FP), or exploratory
// input into one of the four orthogonal engineering governance actions defined
// in docs/MORPHEME_FP_FN_TRIAGE_METHODOLOGY.md:
//
//  1. STEP_1_ALIGNED_NO_ACTION
//  2. STEP_2_EXTEND_MORPHEME_REDUCTION          (representation gap; fix atoms/boundaries/composites first)
//  3. STEP_3_CALIBRATE_OR_TRAIN_MODEL           (separable in Semantic128; add contrastive pairs & train)
//  4. STEP_4_REQUIRE_URL_HTTP_CONTEXT_OR_ABSTAIN (inherent single-string ambiguity; require HTTP context or abstain)
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/triage"
)

// TriageStep identifies the deterministic remediation bucket from the 4-step SOP.
type TriageStep string

const (
	Step1AlignedNoAction              TriageStep = "STEP_1_ALIGNED_NO_ACTION"
	Step2ExtendMorphemeReduction      TriageStep = "STEP_2_EXTEND_MORPHEME_REDUCTION"
	Step3CalibrateOrTrainModel        TriageStep = "STEP_3_CALIBRATE_OR_TRAIN_MODEL"
	Step4RequireURLHTTPContextAbstain TriageStep = "STEP_4_REQUIRE_URL_HTTP_CONTEXT_OR_ABSTAIN"
)

// CaseInput describes a single interactive or batch JSONL triage item.
type CaseInput struct {
	ID       string `json:"id,omitempty"`
	Mode     string `json:"mode,omitempty"`     // payload, query, form, json, http
	Expected string `json:"expected,omitempty"` // attack, benign, or "" (exploratory)
	Input    string `json:"input"`
	Contrast string `json:"contrast,omitempty"` // Optional minimal-edit opposite-class reference
}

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
	Repeated  bool   `json:"repeated_sym,omitempty"`
	ExactByte bool   `json:"exact_byte_verified,omitempty"`
}

type BoundaryDump struct {
	Index       int      `json:"index"`
	RawSpan     [2]int   `json:"raw_span"`
	Strength    string   `json:"strength"`
	Kinds       []string `json:"kinds"`
	LowConf     bool     `json:"low_confidence,omitempty"`
	Decoded     bool     `json:"decoded,omitempty"`
	HardBarrier bool     `json:"hard_barrier,omitempty"`
}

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
}

type IslandDump struct {
	OperatorSpan    *[2]int  `json:"operator_span,omitempty"`
	EdgeGap         []string `json:"edge_gap,omitempty"`
	EdgeAfterPhrase bool     `json:"edge_after_phrase,omitempty"`
	OperatorGap     []string `json:"operator_gap,omitempty"`
	OperandGap      []string `json:"operand_gap,omitempty"`
	HeadSpan        [2]int   `json:"head_span"`
	HeadKind        string   `json:"head_kind"`
	Edge            string   `json:"edge,omitempty"`
	EdgeStart       *int     `json:"edge_start,omitempty"`
	OperandSpan     *[2]int  `json:"operand_span,omitempty"`
	OperandTruth    string   `json:"operand_truth,omitempty"`
	Terminated      bool     `json:"terminated,omitempty"`
	PrimaryComp     string   `json:"primary_comp"`
	Fragments       []string `json:"fragments"`
	Truth           string   `json:"truth"`
	RawSpan         [2]int   `json:"raw_span"`
	Excerpt         string   `json:"excerpt"`
	AtomCount       uint16   `json:"atom_count"`
	CompCount       uint16   `json:"comp_count"`
	MaxDepth        uint8    `json:"max_depth"`
	Salience        float32  `json:"salience"`
}

type FeatureActivation struct {
	Dim   int     `json:"dim"`
	Name  string  `json:"name"`
	Value float32 `json:"value"`
}

type FeatureDelta struct {
	Dim         int     `json:"dim"`
	Name        string  `json:"name"`
	InputVal    float32 `json:"input_val"`
	ContrastVal float32 `json:"contrast_val"`
	AbsDiff     float32 `json:"abs_diff"`
}

type ContrastDiagnosis struct {
	Incomplete             bool           `json:"incomplete,omitempty"`
	ContrastExcerpt        string         `json:"contrast_excerpt"`
	LegacyPVec2xCosineSim  float64        `json:"legacy_pvec2x_cosine_sim"`
	Semantic64CosineSim    float64        `json:"semantic64_cosine_sim"`
	Semantic128CosineSim   float64        `json:"semantic128_cosine_sim"`
	SeparableInSemantic128 bool           `json:"separable_in_semantic128"`
	TopSeparatingCoords    []FeatureDelta `json:"top_separating_coords"`
}

type BaselineVerdict struct {
	Surface        string  `json:"surface"`
	ShadowAction   string  `json:"shadow_action,omitempty"`
	Evidence       *[2]int `json:"localized_span,omitempty"`
	Error          string  `json:"error,omitempty"`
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

// Dump offsets are relative to this one field. Wire is supplied only
// for an exact, contiguous interval in the request.
type FieldCoordinates struct {
	Execution  *secvec.FieldExecution `json:"execution,omitempty"`
	Index      int                    `json:"index"`
	Location   string                 `json:"location"`
	Wire       *[2]int                `json:"wire_span,omitempty"`
	Attributed bool                   `json:"attributed"`
}

type MorphemeSummary struct {
	Field             *FieldCoordinates   `json:"field,omitempty"`
	OverflowFields    int                 `json:"overflow_fields,omitempty"`
	Mode              string              `json:"mode"`
	DerivedChanged    bool                `json:"derived_changed"`
	StatusIncomplete  bool                `json:"status_incomplete"`
	HasOverflow       bool                `json:"has_overflow"`
	BytesScanned      uint32              `json:"bytes_scanned"`
	AtomsEmitted      uint32              `json:"atoms_emitted"`
	BoundariesEmitted uint32              `json:"boundaries_emitted"`
	CompositesReduced uint32              `json:"composites_reduced"`
	IslandsFormed     uint32              `json:"islands_formed"`
	RelationsProven   uint32              `json:"relations_proven"`
	DominantLanguage  string              `json:"dominant_language"`
	LanguageAmbiguity float32             `json:"language_ambiguity"`
	LanguageConflict  float32             `json:"language_conflict"`
	ActiveFragments   []string            `json:"active_fragments"`
	Atoms             []AtomDump          `json:"atoms"`
	NotableBoundaries []BoundaryDump      `json:"notable_boundaries,omitempty"`
	Composites        []CompositeDump     `json:"composites,omitempty"`
	Islands           []IslandDump        `json:"islands,omitempty"`
	TopSemanticCoords []FeatureActivation `json:"top_semantic128_coords"`
}

type TriageRecommendation struct {
	CalibrationEvidence string `json:"calibration_evidence,omitempty"`

	OutcomeType string     `json:"outcome_type"` // PASS, FN, FP, EXPLORATORY
	Step        TriageStep `json:"step"`
	Summary     string     `json:"summary"`
	RootCauses  []string   `json:"root_causes"`
	NextActions []string   `json:"next_actions"`
	Guardrails  []string   `json:"guardrails"`
}

type TriageReport struct {
	ID             string               `json:"id,omitempty"`
	Expected       string               `json:"expected,omitempty"`
	Baseline       BaselineVerdict      `json:"baseline_b0"`
	Morpheme       MorphemeSummary      `json:"morpheme_xray"`
	Contrast       *ContrastDiagnosis   `json:"contrast_analysis,omitempty"`
	Recommendation TriageRecommendation `json:"recommendation"`
}

func parseInputMode(s string) (morpheme.InputMode, string) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "query":
		return morpheme.ModeQuery, "query"
	case "form":
		return morpheme.ModeForm, "form"
	case "json":
		return morpheme.ModeJSON, "json"
	case "http":
		return morpheme.ModeHTTPField, "http"
	default:
		return morpheme.ModePayload, "payload"
	}
}

func payloadBaseline(raw []byte) BaselineVerdict {
	base := BaselineVerdict{Surface: "payload"}
	det, err := secvec.DefaultPayloadModel()
	if err != nil {
		base.Incomplete, base.Review, base.Error = true, true, err.Error()
		return base
	}
	res, err := det.DetectPayload(raw)
	if err != nil {
		base.Incomplete, base.Review, base.Error = true, true, err.Error()
		return base
	}
	base.Alert, base.Review, base.Incomplete = res.Alert, res.Review, res.Incomplete
	base.Risk, base.Family, base.Source = res.Risk, res.Family, string(res.Source)
	base.PredictedClass, base.ModelIsAttack, base.Confidence = res.Prediction.Label, res.Prediction.IsAttack, res.Prediction.Confidence
	if res.Evidence.Localized {
		base.Evidence = &[2]int{res.Evidence.ByteStart, res.Evidence.ByteEnd}
	}
	return base
}

// RunTriage compares the detector and the representation for one value.
// For HTTP, the attributed field wins. With no attribution we display
// the largest local island, explicitly marked as an unbound diagnostic.
func RunTriage(c CaseInput) TriageReport {
	mode, name := parseInputMode(c.Mode)
	raw := []byte(c.Input)
	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly = mode, mode != morpheme.ModePayload
	var base BaselineVerdict
	var selected *secvec.MorphemeHTTPField
	var overflow int
	if name == "http" {
		var fields []secvec.MorphemeHTTPField
		base, fields = httpBaseline(raw)
		base.HTTPFields = len(fields)
		line, _, _ := strings.Cut(c.Input, "\n")
		if req := strings.Fields(line); len(req) >= 2 {
			base.HTTPMethod = req[0]
			base.HTTPPath, _, _ = strings.Cut(req[1], "?")
		}
		selected, ws, overflow = secvec.InspectMorphemeFields(fields, cfg, ws)
		if selected != nil {
			raw, cfg.Mode = selected.Raw, selected.Mode
			c.Input = string(raw)
		} else {
			raw = nil
			c.Input = ""
		}
	} else {
		if cfg.DeclaredOnly {
			f := secvec.MorphemeHTTPField{Raw: raw, Mode: cfg.Mode}
			f.ScanInto(ws, cfg)
		} else {
			ws.Scan(raw, cfg)
		}
		base = payloadBaseline(raw)
		if name != "payload" {
			base.Surface = "field_proxy"
		}
	}
	vec := ws.ProjectVector()
	ms := buildMorphemeSummary(ws, vec, raw, name)
	ms.OverflowFields = overflow
	if selected != nil {
		ms.Field = &FieldCoordinates{Execution: selected.Execution, Index: selected.Index, Location: string(selected.Location), Attributed: selected.Attributed}
		if s := selected.Wire; s.End > s.Start {
			ms.Field.Wire = &[2]int{s.Start, s.End}
		}
	}
	if base.Surface == "field_proxy" && (ms.HasOverflow || ms.OverflowFields > 0) {
		base.Alert, base.Review, base.Incomplete = false, true, true
		base.Evidence = nil
	}
	var contrast *ContrastDiagnosis
	if len(raw) > 0 && strings.TrimSpace(c.Contrast) != "" {
		cd := analyzeContrast(raw, []byte(c.Contrast), cfg, vec)
		if ws.Status.IsIncomplete() || ws.Status&morpheme.StatusInvalidEncoding != 0 {
			cd.Incomplete, cd.SeparableInSemantic128 = true, false
		}
		contrast = &cd
	}
	rec := classifyFourStepRecommendation(c, base, ws, vec, ms, contrast)
	if rec.Step == Step3CalibrateOrTrainModel {
		var path *secvec.FieldExecution
		if ms.Field != nil {
			path = ms.Field.Execution
		}
		status, action := triage.CalibrationAdvice(path, contrast != nil, contrast != nil && !contrast.Incomplete && contrast.SeparableInSemantic128)
		rec.CalibrationEvidence = status
		if status != "contrast_separable" {
			rec.Summary = action
			rec.NextActions = []string{action}
		} else {
			rec.NextActions = append([]string{action}, rec.NextActions...)
		}
	}
	return TriageReport{ID: c.ID, Expected: strings.ToLower(strings.TrimSpace(c.Expected)), Baseline: base, Morpheme: ms, Contrast: contrast,
		Recommendation: rec}
}

func analyzeContrast(aBytes, bBytes []byte, cfg morpheme.Config, aSem morpheme.Semantic128) ContrastDiagnosis {
	p2A := secvec.EmbedPayload2x(aBytes)
	p2B := secvec.EmbedPayload2x(bBytes)

	wsB := morpheme.NewWorkspace()
	if cfg.DeclaredOnly {
		f := secvec.MorphemeHTTPField{Raw: bBytes, Mode: cfg.Mode}
		f.ScanInto(wsB, cfg)
	} else {
		wsB.Scan(bBytes, cfg)
	}
	incomplete := wsB.Status.IsIncomplete() || wsB.Status&morpheme.StatusInvalidEncoding != 0
	bSem := wsB.ProjectVector()

	cosLegacy := cosineSimSlice(p2A[:], p2B[:])
	cosSem64 := cosineSimSlice(aSem[:64], bSem[:64])
	cosSem128 := cosineSimSlice(aSem[:], bSem[:])

	names := morpheme.FeatureNames128()
	deltas := make([]FeatureDelta, 0, morpheme.DimSemantic128)
	for i := 0; i < morpheme.DimSemantic128; i++ {
		diff := float32(math.Abs(float64(aSem[i] - bSem[i])))
		if diff >= 0.02 {
			deltas = append(deltas, FeatureDelta{
				Dim:         i,
				Name:        names[i],
				InputVal:    aSem[i],
				ContrastVal: bSem[i],
				AbsDiff:     diff,
			})
		}
	}
	sort.Slice(deltas, func(i, j int) bool {
		return deltas[i].AbsDiff > deltas[j].AbsDiff
	})
	if len(deltas) > 8 {
		deltas = deltas[:8]
	}

	return ContrastDiagnosis{
		ContrastExcerpt:        safeExcerpt(bBytes, 0, len(bBytes), 80),
		LegacyPVec2xCosineSim:  cosLegacy,
		Semantic64CosineSim:    cosSem64,
		Semantic128CosineSim:   cosSem128,
		Incomplete:             incomplete,
		SeparableInSemantic128: !incomplete && cosSem128 < 0.90,
		TopSeparatingCoords:    deltas,
	}
}

func classifyFourStepRecommendation(
	c CaseInput,
	base BaselineVerdict,
	ws *morpheme.Workspace,
	semVec morpheme.Semantic128,
	msum MorphemeSummary,
	contrast *ContrastDiagnosis,
) TriageRecommendation {
	exp := strings.ToLower(strings.TrimSpace(c.Expected))
	outcome := "EXPLORATORY"
	switch exp {
	case "attack", "malicious", "1", "true":
		exp = "attack"
		if base.Alert {
			outcome = "PASS"
		} else {
			outcome = "FN"
		}
	case "benign", "normal", "clean", "0", "false":
		exp = "benign"
		if !base.Alert {
			outcome = "PASS"
		} else {
			outcome = "FP"
		}
	}

	if base.Incomplete || base.Error != "" || msum.HasOverflow || msum.OverflowFields > 0 {
		return TriageRecommendation{OutcomeType: "REVIEW", Step: Step2ExtendMorphemeReduction,
			Summary:     "覆盖不完整或语素资源超限，保留复核状态，不能自动放行或阻断。",
			RootCauses:  []string{fmt.Sprintf("检测覆盖不完整=%t，当前值超限=%t，超限字段数=%d", base.Incomplete, msum.HasOverflow, msum.OverflowFields)},
			NextActions: []string{"核对报文覆盖、解码视图和有界归约栈，补齐相邻正常样本后复验。"},
			Guardrails:  []string{"保留原始标签与分母，复核不得折算成命中。"}}
	}
	if msum.Mode == "http" && msum.Field == nil {
		if base.Surface == "field_proxy" {
			outcome = "EXPLORATORY"
		}
		return TriageRecommendation{OutcomeType: outcome, Step: Step4RequireURLHTTPContextAbstain,
			Summary:    "请求没有可独立定位的用户参数。请核对路由、字段角色和协议解析状态。",
			Guardrails: []string{"不能将协议头或整个报文当作单个用户值补扫。"}}
	}
	// Gather key structural witnesses from Semantic128 & Workspace
	hasBreakout := semVec[48] > 0 || semVec[50] > 0 || semVec[52] > 0 || semVec[53] > 0 // left_open, isolated_pred, detached_attr, unmatched_delim
	hasSmugglingBound := semVec[18] > 0 || semVec[20] > 0 || semVec[24] > 0 || semVec[27] > 0 || semVec[28] > 0 || semVec[14] > 0 || semVec[15] > 0
	hasHighSalienceIsland := semVec[60] >= 0.45 // island_max_salience
	hasTautology := semVec[56] > 0 || semVec[59] > 0
	hasExecStructure := semVec[36] > 0 || semVec[42] > 0 || semVec[44] > 0 || semVec[45] > 0 // call, element_start, pipeline, subshell/template
	inFence := semVec[78] > 0

	// Check for inherent single-payload context-dependent ambiguity (Step 4):
	// 1) Bare single/double identifier or word without breakout, smuggling boundaries, calls, tags, or pipelines (e.g. "id", "whoami", "like", "java.lang.Object")
	// 2) Clean file path / host:port / filename without "../" traversal or NUL/control smuggling (e.g. "/var/log/nginx/access.log", "127.0.0.1:8080", "image_001.png")
	isContextDependentScalarOrPath := isInherentContextAmbiguousInput(c.Input, ws, hasBreakout, hasSmugglingBound, hasExecStructure, hasTautology)

	if outcome == "PASS" && (!isContextDependentScalarOrPath || msum.Mode == "http") {
		return TriageRecommendation{
			OutcomeType: outcome,
			Step:        Step1AlignedNoAction,
			Summary:     "基线裁决已与预期标签一致，且语素层特征无结构性冲突，无需修改规则或重训。",
			RootCauses:  []string{"当前检测结果与预期一致（Alert=" + fmt.Sprint(base.Alert) + ", Class=" + base.PredictedClass + "）。"},
			NextActions: []string{"可将此样本纳入离线回归集固化监控，无需改动代码或模型权重。"},
			Guardrails:  []string{"严禁修改既有正式评估集标签或分母。"},
		}
	}

	// ---- Branch: Step 4 (Requires URL / HTTP Context or Abstain) ----
	if isContextDependentScalarOrPath {
		reasons := []string{
			"单载荷属于无引号逃逸、无畸形编码边界、无复合注入链的孤立词元 / 纯路径 / 地址字面量。",
			"仅凭单段字节流在形式语言上无法区分业务合法参数与探针（脱离路由与字段角色强判必然造成业务误报）。",
		}
		if outcome == "FP" {
			reasons = append(reasons, fmt.Sprintf("基线在无 HTTP 上下文时直接给出了 Alert=true (Family=%s, Risk=%.3f)，属于跨族/无上下文过激告警。", base.Family, base.Risk))
		} else if outcome == "FN" {
			reasons = append(reasons, "基线未对孤立裸词直接报 Alert，这符合单载荷语义边界。")
		}
		return TriageRecommendation{
			OutcomeType: outcome,
			Step:        Step4RequireURLHTTPContextAbstain,
			Summary:     "单载荷形式语言固有歧义：必须上移至 URL 路由 / HTTP 字段角色 / HTTPProfile / EdgeGuard 上下文裁决；缺省上下文时不应报阻断。",
			RootCauses:  reasons,
			NextActions: []string{
				"使用 `-mode http` 传入完整 HTTP 请求报文，核查 URL 路由、ParamLocation（path/query/header/cookie/body）及 HTTPRole。",
				"在 HTTP 侧通过 HTTPProfile 路由契约或 EdgeGuard 同源 IP 多请求高频变异窗口联合判定。",
				"在缺乏 URL / HTTP 上下文的纯 Payload 接口下，阻断策略保持 Allow / Observe（或离线 Review），不强制拉高单串告警。",
			},
			Guardrails: []string{
				"严禁将 `id`、`whoami`、`like`、`/var/log/...`、`127.0.0.1` 等孤立短词/纯路径硬塞入单 Payload 正样本重训！",
				"严禁通过下调全局告警阈值来换取裸词命中率。",
			},
		}
	}

	// A partial view can produce a low cosine for reasons unrelated to
	// the distinction between the two labels.
	if contrast != nil && contrast.Incomplete {
		return TriageRecommendation{OutcomeType: outcome, Step: Step2ExtendMorphemeReduction,
			Summary:     "至少一侧的语素视图不完整或编码无效，无法判断对照是否可分。",
			NextActions: []string{"检查原始字节、解码来源和资源上限后重新分诊。"},
			Guardrails:  []string{"不使用不完整对照的余弦相似度指导校准或训练。"}}
	}

	// ---- Check Contrast Separability (Step 2 vs Step 3) ----
	if contrast != nil && contrast.SeparableInSemantic128 && (outcome == "FN" || outcome == "FP") {
		return TriageRecommendation{OutcomeType: outcome, Step: Step3CalibrateOrTrainModel,
			Summary:     "局部表征已经可分。先检查字段选择、特征投影和裁决，再使用授权训练分区做对照校准。",
			RootCauses:  []string{fmt.Sprintf("Semantic128 余弦相似度为 %.4f，低于分诊界线 0.90。", contrast.Semantic128CosineSim)},
			NextActions: []string{"核对最小编辑对照和字段角色，将同一模板限定在同一训练分区。"},
			Guardrails:  []string{"禁止将评估样本、分数或标签用于训练和调阈值，不补单例规则。"}}
	}
	if contrast != nil && !contrast.SeparableInSemantic128 {
		return TriageRecommendation{
			OutcomeType: outcome,
			Step:        Step2ExtendMorphemeReduction,
			Summary:     fmt.Sprintf("表征空间尚未拉开（与对立样本 Semantic128 余弦相似度高达 %.4f >= 0.90）：必须先补底层通用语素/边界/组合归约，严禁此时直接训模型！", contrast.Semantic128CosineSim),
			RootCauses: []string{
				fmt.Sprintf("当前样本与对立对照样本在 Semantic128 空间余弦相似度为 %.4f（PVec2x 为 %.4f），存在表征重叠。", contrast.Semantic128CosineSim, contrast.LegacyPVec2xCosineSim),
				"若在特征未可分前强行调权重或加 HardNegative 训练，会直接污染对立类别的分类超平面。",
			},
			NextActions: []string{
				"检查 atoms / notable_boundaries / composites Dump，定位丢失的字符折叠、边界类型或二元/高阶语法归约。",
				"在 morpheme 包中补充语言无关的通用词法/边界/局部 AST 归约（禁止硬编码具体业务字面量）。",
				"补完后重跑 `secvec-morpheme-triage -contrast ...`，确认 Semantic128 余弦相似度降至 < 0.90 后再进入 Step 3。",
			},
			Guardrails: []string{
				"Feature-Label Hygiene 门禁：特征未拉开前，严禁调整分类器权重或新增带高权重的 HardNegative 样本！",
			},
		}
	}

	// ---- Outcome == FN: decide Step 2 (Representation Gap) vs Step 3 (Model Learning/Calibration) ----
	if outcome == "FN" {
		hasStrongMorphemeEvidence := hasBreakout || hasSmugglingBound || hasHighSalienceIsland || hasTautology || hasExecStructure
		if !hasStrongMorphemeEvidence {
			return TriageRecommendation{
				OutcomeType: outcome,
				Step:        Step2ExtendMorphemeReduction,
				Summary:     "语素表征盲区（漏报样本未触发任何破闭合残片、畸形边界或高显著度语法岛）：需先扩充底层语素/边界/组合归约。",
				RootCauses: []string{
					fmt.Sprintf("扫描 %d 字节仅归约出 %d 个高级语素、%d 个语法岛（最大显著度 %.2f），且无低置信/解码突变边界。", msum.BytesScanned, msum.CompositesReduced, msum.IslandsFormed, semVec[60]),
					"说明该绕过形态的编码层或语法组合尚未被 Layer 1-4 捕获。",
				},
				NextActions: []string{
					"核查 derived_stream.go / scanner.go 是否存在未覆盖的编码转义或分隔边界。",
					"核查 reducers.go 是否缺少对应的通用结构组合（如新型包装器调用、特殊重定向或模板定界符）。",
				},
				Guardrails: []string{
					"只允许添加语言通用词法/语法结构，严禁添加针对单条 Payload 字符串的特判规则。",
				},
			}
		}

		// Morpheme space ALREADY captured strong structural/boundary evidence! -> Step 3!
		var clues []string
		if hasBreakout {
			clues = append(clues, "局部 AST 破闭合/悬空残片已激活")
		}
		if hasSmugglingBound {
			clues = append(clues, "一等边界层已捕获混淆/解码突变/控制符证据")
		}
		if hasTautology {
			clues = append(clues, "局部语义层已证明恒真/自反关系")
		}
		if hasExecStructure || hasHighSalienceIsland {
			clues = append(clues, fmt.Sprintf("高显著度语法岛已形成 (max_salience=%.2f)", semVec[60]))
		}
		return TriageRecommendation{
			OutcomeType: outcome,
			Step:        Step3CalibrateOrTrainModel,
			Summary:     "语素特征空间已清晰捕获攻击结构，仅旧模型/权重未覆盖：走模型学习与权重校准，零新增硬编码规则！",
			RootCauses: []string{
				"语素内核已成功提取区分特征：" + strings.Join(clues, "；") + "。",
				fmt.Sprintf("旧基线 B0 仍判为 Alert=false (Class=%s, Risk=%.3f)，属于分类决策面覆盖不足而非词法/语法盲区。", base.PredictedClass, base.Risk),
			},
			NextActions: []string{
				"无需修改扫描器或编写正则补丁！",
				"在合规授权训练集中按语义模板补充该结构的正样本 + 最小编辑距离正常对照样本（覆盖 raw/query/json 多视图）。",
				"通过 Sidecar / DeepV3+GBDT 训练器更新模型权重与类别校准偏置。",
			},
			Guardrails: []string{
				"严禁使用 evaluation_only / training_eligible=false 评估语料参与训练或调阈值！",
			},
		}
	}

	// ---- Outcome == FP (or Exploratory): decide Step 3 vs Step 2 ----
	if outcome == "FP" {
		benignContextClear := !hasBreakout && !hasSmugglingBound && (semVec[74] >= 0.25 || semVec[73] >= 0.25 || semVec[68] >= 0.25 || inFence || semVec[46] >= 0.50)
		if benignContextClear {
			return TriageRecommendation{
				OutcomeType: outcome,
				Step:        Step3CalibrateOrTrainModel,
				Summary:     "语素特征已证明结构闭合/正常文档或配置语境（无破闭合逃逸与混淆边界），旧基线因字面关键词碰撞误报：走对比样本扩充与模型权重优化！",
				RootCauses: []string{
					fmt.Sprintf("旧基线触发误报 (Family=%s, Class=%s, Risk=%.3f)，源于字面关键字/符号碰撞。", base.Family, base.PredictedClass, base.Risk),
					fmt.Sprintf("语素 X 光显示：零破闭合残片、零混淆控制边界（complete_ratio=%.2f, prose_doc=%.2f, config=%.2f, in_fence=%v）。", semVec[46], semVec[74], semVec[73], inFence),
				},
				NextActions: []string{
					"无需加粗暴白名单！将该类正常业务表达作为 IsHardNegative=true 加入合规训练集。",
					"同步配对至少 50% 比例的『同外壳夹带真实逃逸结构（如引号逃逸/子命令）』正样本，防止模型学出免检外壳。",
					"重训或校准模型权重。",
				},
				Guardrails: []string{
					"禁止通过全局放行技术文本/配置外观来压误报（必须保留反夹带对比正样本）。",
				},
			}
		}

		return TriageRecommendation{
			OutcomeType: outcome,
			Step:        Step2ExtendMorphemeReduction,
			Summary:     "正常样本在语素层触发了伪破闭合或歧义结构：需先在语素归约层消解该正常语法（如业务 DSL / 正则字面量 / 特殊标点配平），再重训模型。",
			RootCauses: []string{
				fmt.Sprintf("正常样本在当前语素扫描中激活了破闭合/异常边界信号 (breakout=%v, smuggling_bound=%v)，与攻击结构发生同构碰撞。", hasBreakout, hasSmugglingBound),
			},
			NextActions: []string{
				"检查 atoms 与 composites Dump，确认哪个符号（如正则 `^...$`、单撇号缩写 `don't`、管道表格 `a | b`）被误判为未闭合逃逸。",
				"在通用词法/语法层完善该闭合配平表示，验证与真实注入的 Semantic128 距离拉开后再重训模型。",
			},
			Guardrails: []string{
				"严禁在异常特征未消解的状态下将该样本标为 HardNegative 强训（否则会削弱真实破闭合注入的召回率）。",
			},
		}
	}

	// Exploratory mode (no --expected specified)
	return TriageRecommendation{
		OutcomeType: "EXPLORATORY",
		Step:        Step1AlignedNoAction,
		Summary:     "探索性白盒语素 X 光诊断完成（传入 `-expected attack` 或 `-expected benign` 可激活自动四步分诊处方）。",
		RootCauses: []string{
			fmt.Sprintf("基线 B0: Alert=%v, Review=%v, Class=%s, Risk=%.3f；语素层: %d Atoms, %d Composites, %d Islands, 主语言=%s。",
				base.Alert, base.Review, base.PredictedClass, base.Risk, msum.AtomsEmitted, msum.CompositesReduced, msum.IslandsFormed, msum.DominantLanguage),
		},
		NextActions: []string{
			"附加 `-expected attack|benign` 与可选 `-contrast <对立样本>` 获取精确的 Step 2 / Step 3 / Step 4 治理建议。",
		},
	}
}

func isInherentContextAmbiguousInput(
	raw string,
	ws *morpheme.Workspace,
	hasBreakout, hasSmugglingBound, hasExecStructure, hasTautology bool,
) bool {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 96 {
		return false
	}
	if hasBreakout || hasSmugglingBound || hasExecStructure || hasTautology {
		return false
	}
	// Traversal sequences "../" or "..\" are explicit relative breakout attempts, NOT benign context paths
	if strings.Contains(trimmed, "../") || strings.Contains(trimmed, `..\`) {
		return false
	}

	atoms := ws.PrimaryAtoms()
	if ws.DerivedChanged() {
		atoms = ws.DerivedAtoms()
	}
	if len(atoms) == 0 {
		return false
	}

	// Case 1: Single bare identifier/keyword/number token (e.g. "id", "whoami", "select", "like")
	if len(atoms) == 1 && (atoms[0].IsIdentifierLike() || atoms[0].IsNumeric()) {
		return true
	}

	// Case 2: Dotted package/class/filename or host:port or clean absolute/relative path without quotes/spaces/metachars
	// e.g. "java.lang.Object", "image_001.png", "/var/log/nginx/access.log", "C:\Windows\Temp\a.log", "127.0.0.1:8080"
	if !strings.ContainsAny(trimmed, " \t\r\n'\"`;|&$<>(){}") {
		allPathOrHostAtoms := true
		for _, a := range atoms {
			if a.IsIdentifierLike() || a.IsNumeric() || a.Op == morpheme.OpDot || a.Op == morpheme.OpDiv ||
				a.Op == morpheme.OpSub || a.Op == morpheme.OpColonKV || a.Kind == morpheme.AtomEscape {
				continue
			}
			allPathOrHostAtoms = false
			break
		}
		if allPathOrHostAtoms {
			return true
		}
	}
	return false
}

func buildMorphemeSummary(ws *morpheme.Workspace, vec morpheme.Semantic128, raw []byte, mode string) MorphemeSummary {
	atoms := ws.PrimaryAtoms()
	bounds := ws.PrimaryBoundaries()
	if ws.DerivedChanged() {
		atoms = ws.DerivedAtoms()
		bounds = ws.DerivedBoundaries()
	}
	comps := ws.EffectiveComposites()
	islands := ws.EffectiveIslands()
	langs := ws.EffectiveLanguages()

	atomDumps := make([]AtomDump, 0, minInt(len(atoms), 32))
	for i := 0; i < len(atoms) && i < 32; i++ {
		a := atoms[i]
		atomDumps = append(atomDumps, AtomDump{
			Index:     i,
			Kind:      atomKindName(a.Kind),
			Family:    atomFamilyName(a.Kind.Family()),
			RawSpan:   [2]int{int(a.RawStart), int(a.RawEnd)},
			Excerpt:   safeExcerpt(raw, int(a.RawStart), int(a.RawEnd), 40),
			Decoded:   a.Flags&morpheme.AtomFlagFromDecoded != 0,
			Fullwidth: a.Flags&morpheme.AtomFlagFullwidthFolded != 0,
			MixedScrp: a.Flags&morpheme.AtomFlagMixedScriptToken != 0,
			CJKProse:  a.Flags&morpheme.AtomFlagCJKOrIntlWord != 0,
			Repeated:  a.Flags&morpheme.AtomFlagRepeatedLocalSym != 0,
			ExactByte: a.Flags&morpheme.AtomFlagExactByteVerified != 0,
		})
	}

	var bndDumps []BoundaryDump
	for i := 0; i < len(bounds) && len(bndDumps) < 24; i++ {
		b := bounds[i]
		notable := b.Flags&(morpheme.BoundFlagLowersConfidence|morpheme.BoundFlagDecoded|morpheme.BoundFlagHardBarrier) != 0 ||
			b.KindMask&(morpheme.BoundCommentCandidate|morpheme.BoundNumIdent|morpheme.BoundControlChar|morpheme.BoundUnicodeSeparator|morpheme.BoundDecodeLayerDelta|morpheme.BoundHTTPField|morpheme.BoundDocRegion) != 0
		if !notable {
			continue
		}
		bndDumps = append(bndDumps, BoundaryDump{
			Index:       i,
			RawSpan:     [2]int{int(b.RawStart), int(b.RawEnd)},
			Strength:    boundaryStrengthName(b.Strength),
			Kinds:       boundaryKindNames(b.EffectiveKindMask()),
			LowConf:     b.Flags&morpheme.BoundFlagLowersConfidence != 0,
			Decoded:     b.Flags&morpheme.BoundFlagDecoded != 0,
			HardBarrier: b.BlocksReduction(),
		})
	}

	compDumps := make([]CompositeDump, 0, minInt(len(comps), 24))
	for i := 0; i < len(comps) && i < 24; i++ {
		c := comps[i]
		compDumps = append(compDumps, CompositeDump{
			Kind:      compositeKindName(c.Kind),
			Fragment:  fragmentKindName(c.Frag),
			Truth:     truthName(c.Truth),
			ValRel:    valRelName(c.ValRel),
			RawSpan:   [2]int{int(c.RawStart), int(c.RawEnd)},
			Excerpt:   safeExcerpt(raw, int(c.RawStart), int(c.RawEnd), 48),
			Depth:     c.Depth,
			LowConf:   c.Flags&morpheme.CompFlagHasLowConfBound != 0,
			LeftOpen:  c.Flags&morpheme.CompFlagLeftExternalOpen != 0,
			RightOpen: c.Flags&morpheme.CompFlagRightExternalOpen != 0,
			InFence:   c.Flags&morpheme.CompFlagInsideDocFence != 0,
		})
	}

	islDumps := make([]IslandDump, 0, len(islands))
	for _, isl := range islands {
		d := IslandDump{
			HeadKind:    compositeKindName(isl.Head.Kind),
			HeadSpan:    [2]int{int(isl.Head.RawStart), int(isl.Head.RawEnd)},
			PrimaryComp: compositeKindName(isl.PrimaryComp),
			Fragments:   fragmentMaskNames(isl.FragMask),
			Truth:       truthName(isl.Truth),
			RawSpan:     [2]int{int(isl.RawStart), int(isl.RawEnd)},
			Excerpt:     safeExcerpt(raw, int(isl.RawStart), int(isl.RawEnd), 56),
			AtomCount:   isl.AtomCount,
			CompCount:   isl.CompCount,
			MaxDepth:    isl.MaxDepth,
			Salience:    isl.Salience,
		}
		if b := isl.Binding; b.OperandEnd > b.OperandStart {
			d.OperandSpan = &[2]int{int(b.OperandStart), int(b.OperandEnd)}
			d.OperandTruth = truthName(b.OperandTruth)
			if b.OperatorEnd > b.OperatorStart {
				d.OperatorSpan = &[2]int{int(b.OperatorStart), int(b.OperatorEnd)}
				d.OperatorGap = boundaryKindNames(b.OperatorGap)
				d.OperandGap = boundaryKindNames(b.OperandGap)
			}
			d.Terminated = b.Terminated
			if b.Edge != morpheme.AtomNone {
				start := int(b.EdgeStart)
				d.Edge, d.EdgeStart = atomKindName(b.Edge), &start
				d.EdgeGap, d.EdgeAfterPhrase = boundaryKindNames(b.EdgeGap), b.EdgeAfterPhrase
			}
		}
		islDumps = append(islDumps, d)
	}

	names := morpheme.FeatureNames128()
	var active []FeatureActivation
	// Focus white-box interpretable dimensions [0..79] first
	for i := 0; i < 80; i++ {
		if vec[i] >= 0.05 {
			active = append(active, FeatureActivation{
				Dim:   i,
				Name:  names[i],
				Value: vec[i],
			})
		}
	}
	sort.Slice(active, func(i, j int) bool {
		return active[i].Value > active[j].Value
	})
	if len(active) > 12 {
		active = active[:12]
	}

	return MorphemeSummary{
		Mode:              mode,
		DerivedChanged:    ws.DerivedChanged(),
		StatusIncomplete:  ws.Status.IsIncomplete(),
		HasOverflow:       ws.Status.HasOverflow(),
		BytesScanned:      ws.Ledger.BytesScanned,
		AtomsEmitted:      ws.Ledger.AtomsEmitted,
		BoundariesEmitted: ws.Ledger.BoundariesEmitted,
		CompositesReduced: ws.Ledger.CompositesReduced,
		IslandsFormed:     ws.Ledger.IslandsFormed,
		RelationsProven:   ws.Ledger.RelationsProven,
		DominantLanguage:  languageName(langs.Dominant),
		LanguageAmbiguity: langs.Ambiguity,
		LanguageConflict:  langs.Conflict,
		ActiveFragments:   fragmentMaskNames(ws.EffectiveFragments()),
		Atoms:             atomDumps,
		NotableBoundaries: bndDumps,
		Composites:        compDumps,
		Islands:           islDumps,
		TopSemanticCoords: active,
	}
}

func cosineSimSlice(a, b []float32) float64 {
	var dot, na, nb float64
	n := minInt(len(a), len(b))
	for i := 0; i < n; i++ {
		va, vb := float64(a[i]), float64(b[i])
		dot += va * vb
		na += va * va
		nb += vb * vb
	}
	if na == 0 && nb == 0 {
		return 1.0
	}
	if na == 0 || nb == 0 {
		return 0.0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

func safeExcerpt(raw []byte, start, end, maxLen int) string {
	if start < 0 {
		start = 0
	}
	if end > len(raw) {
		end = len(raw)
	}
	if start >= end || start >= len(raw) {
		return ""
	}
	s := string(raw[start:end])
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\t", `\t`)
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func printHumanReport(w io.Writer, rep TriageReport) {
	fmt.Fprintf(w, "========================================================================\n")
	fmt.Fprintf(w, " SecVec Morpheme X-Ray & 4-Step FP/FN Triage Report\n")
	if rep.ID != "" {
		fmt.Fprintf(w, " Case ID  : %s\n", rep.ID)
	}
	fmt.Fprintf(w, " Mode     : %s | Expected: %s | Outcome: %s\n",
		rep.Morpheme.Mode, nonEmpty(rep.Expected, "(exploratory)"), rep.Recommendation.OutcomeType)
	fmt.Fprintf(w, "========================================================================\n")
	fmt.Fprintf(w, "[1] Baseline (B0) Verdict (%s)\n", rep.Baseline.Surface)
	if rep.Baseline.Error != "" {
		fmt.Fprintf(w, "    Error %s\n", rep.Baseline.Error)
	}
	if rep.Baseline.ShadowAction != "" {
		fmt.Fprintf(w, "    HTTP shadow %s\n", rep.Baseline.ShadowAction)
	}
	if e := rep.Baseline.Evidence; e != nil {
		fmt.Fprintf(w, "    Localized [%d,%d)\n", e[0], e[1])
	}
	if f := rep.Morpheme.Field; f != nil {
		fmt.Fprintf(w, "    Field #%d %s, attributed=%t, excerpt offsets relative to field", f.Index, f.Location, f.Attributed)
		if s := f.Wire; s != nil {
			fmt.Fprintf(w, ", wire [%d,%d)", s[0], s[1])
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "    Alert=%v | Review=%v | Risk=%.4f | Family=%s | Source=%s | Pred=%s (conf=%.3f)\n",
		rep.Baseline.Alert, rep.Baseline.Review, rep.Baseline.Risk,
		nonEmpty(rep.Baseline.Family, "-"), nonEmpty(rep.Baseline.Source, "-"),
		rep.Baseline.PredictedClass, rep.Baseline.Confidence)
	if rep.Morpheme.Mode == "http" {
		fmt.Fprintf(w, "    HTTP Context: %s %s (Dissected Fields=%d with TransportBoundary isolation)\n",
			rep.Baseline.HTTPMethod, rep.Baseline.HTTPPath, rep.Baseline.HTTPFields)
	}

	fmt.Fprintf(w, "\n[2] Streaming Morpheme Kernel X-Ray (Single-Pass, 0-Alloc Workspace):\n")
	fmt.Fprintf(w, "    Bytes=%d | Atoms=%d | Boundaries=%d | Composites=%d | Islands=%d | Relations=%d\n",
		rep.Morpheme.BytesScanned, rep.Morpheme.AtomsEmitted, rep.Morpheme.BoundariesEmitted,
		rep.Morpheme.CompositesReduced, rep.Morpheme.IslandsFormed, rep.Morpheme.RelationsProven)
	fmt.Fprintf(w, "    DerivedChanged=%v | Incomplete=%v | DominantLang=%s (ambiguity=%.2f, conflict=%.2f)\n",
		rep.Morpheme.DerivedChanged, rep.Morpheme.StatusIncomplete,
		rep.Morpheme.DominantLanguage, rep.Morpheme.LanguageAmbiguity, rep.Morpheme.LanguageConflict)
	if len(rep.Morpheme.ActiveFragments) > 0 {
		fmt.Fprintf(w, "    Partial-AST Fragments: %s\n", strings.Join(rep.Morpheme.ActiveFragments, ", "))
	}
	if len(rep.Morpheme.NotableBoundaries) > 0 {
		fmt.Fprintf(w, "    Notable Boundaries:\n")
		for _, b := range rep.Morpheme.NotableBoundaries {
			fmt.Fprintf(w, "      - #%d [%d:%d] %s kinds=%v lowConf=%v decoded=%v barrier=%v\n",
				b.Index, b.RawSpan[0], b.RawSpan[1], b.Strength, b.Kinds, b.LowConf, b.Decoded, b.HardBarrier)
		}
	}
	if len(rep.Morpheme.Composites) > 0 {
		fmt.Fprintf(w, "    Reduced Composite Atoms:\n")
		for _, c := range rep.Morpheme.Composites {
			fmt.Fprintf(w, "      - [%d:%d] %s (%s) truth=%s rel=%s depth=%d excerpt=%q\n",
				c.RawSpan[0], c.RawSpan[1], c.Kind, c.Fragment, c.Truth, c.ValRel, c.Depth, c.Excerpt)
		}
	}
	for _, i := range rep.Morpheme.Islands {
		fmt.Fprintf(w, "    Island %s [%d,%d) truth=%s", i.HeadKind, i.HeadSpan[0], i.HeadSpan[1], i.Truth)
		if i.EdgeStart != nil {
			fmt.Fprintf(w, " edge=%s@%d before=%v phrase=%t", i.Edge, *i.EdgeStart, i.EdgeGap, i.EdgeAfterPhrase)
		}
		if s := i.OperatorSpan; s != nil {
			fmt.Fprintf(w, " operator=[%d,%d) gaps=%v/%v", s[0], s[1], i.OperatorGap, i.OperandGap)
		}
		if s := i.OperandSpan; s != nil {
			fmt.Fprintf(w, " operand=[%d,%d) truth=%s terminated=%t", s[0], s[1], i.OperandTruth, i.Terminated)
		}
		fmt.Fprintln(w)
	}
	if len(rep.Morpheme.TopSemanticCoords) > 0 {
		fmt.Fprintf(w, "    Top White-Box Semantic128 Activations:\n")
		for _, f := range rep.Morpheme.TopSemanticCoords {
			fmt.Fprintf(w, "      - d[%03d] %-32s = %.4f\n", f.Dim, f.Name, f.Value)
		}
	}

	if rep.Contrast != nil {
		fmt.Fprintf(w, "\n[3] Contrastive Separability Check (vs %q):\n", rep.Contrast.ContrastExcerpt)
		fmt.Fprintf(w, "    Legacy PVec2x Cosine Sim : %.4f\n", rep.Contrast.LegacyPVec2xCosineSim)
		fmt.Fprintf(w, "    Semantic64    Cosine Sim : %.4f\n", rep.Contrast.Semantic64CosineSim)
		fmt.Fprintf(w, "    Semantic128   Cosine Sim : %.4f  (Separable=%v)\n",
			rep.Contrast.Semantic128CosineSim, rep.Contrast.SeparableInSemantic128)
		for _, d := range rep.Contrast.TopSeparatingCoords {
			fmt.Fprintf(w, "      * d[%03d] %-32s input=%.3f vs contrast=%.3f (|diff|=%.3f)\n",
				d.Dim, d.Name, d.InputVal, d.ContrastVal, d.AbsDiff)
		}
	}

	fmt.Fprintf(w, "\n[4] Deterministic 4-Step Governance Prescription:\n")
	fmt.Fprintf(w, "    >>> %s <<<\n", rep.Recommendation.Step)
	fmt.Fprintf(w, "    Summary: %s\n", rep.Recommendation.Summary)
	for _, rc := range rep.Recommendation.RootCauses {
		fmt.Fprintf(w, "    - Root Cause : %s\n", rc)
	}
	for _, act := range rep.Recommendation.NextActions {
		fmt.Fprintf(w, "    + Next Action: %s\n", act)
	}
	for _, g := range rep.Recommendation.Guardrails {
		fmt.Fprintf(w, "    ! Guardrail  : %s\n", g)
	}
	fmt.Fprintf(w, "========================================================================\n")
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func atomKindName(k morpheme.AtomKind) string {
	names := [...]string{
		morpheme.AtomNone:                      "None",
		morpheme.AtomInteger:                   "Integer",
		morpheme.AtomDecimal:                   "Decimal",
		morpheme.AtomSignedNumberCandidate:     "SignedNumber",
		morpheme.AtomHexNumberCandidate:        "HexNumber",
		morpheme.AtomScientificNumberCandidate: "ScientificNumber",
		morpheme.AtomNumberSequence:            "NumberSequence",
		morpheme.AtomNumericPrefix:             "NumericPrefix",
		morpheme.AtomNumericSuffix:             "NumericSuffix",
		morpheme.AtomNumericOverflow:           "NumericOverflow",
		morpheme.AtomNonCanonicalNumber:        "NonCanonicalNumber",
		morpheme.AtomIdentifier:                "Identifier",
		morpheme.AtomWord:                      "Word",
		morpheme.AtomKeywordCandidate:          "KeywordCandidate",
		morpheme.AtomPropertyNameCandidate:     "PropertyName",
		morpheme.AtomVariableCandidate:         "Variable",
		morpheme.AtomTypeNameCandidate:         "TypeName",
		morpheme.AtomFunctionNameCandidate:     "FunctionName",
		morpheme.AtomNamespaceCandidate:        "Namespace",
		morpheme.AtomMixedIdentifier:           "MixedIdentifier",
		morpheme.AtomArithmeticOp:              "ArithmeticOp",
		morpheme.AtomComparisonOp:              "ComparisonOp",
		morpheme.AtomAssignmentOp:              "AssignmentOp",
		morpheme.AtomLogicalOp:                 "LogicalOp",
		morpheme.AtomBitwiseOpCandidate:        "BitwiseOp",
		morpheme.AtomMemberAccessOp:            "MemberAccessOp",
		morpheme.AtomSeparator:                 "Separator",
		morpheme.AtomDelimiter:                 "Delimiter",
		morpheme.AtomPrefixOp:                  "PrefixOp",
		morpheme.AtomSuffixOp:                  "SuffixOp",
		morpheme.AtomQuote:                     "Quote",
		morpheme.AtomEscape:                    "Escape",
		morpheme.AtomBracketOpen:               "BracketOpen",
		morpheme.AtomBracketClose:              "BracketClose",
		morpheme.AtomTagOpenCandidate:          "TagOpen",
		morpheme.AtomTagCloseCandidate:         "TagClose",
		morpheme.AtomColon:                     "Colon",
		morpheme.AtomComma:                     "Comma",
		morpheme.AtomStatementBoundary:         "StatementBoundary",
		morpheme.AtomCommentBoundary:           "CommentBoundary",
		morpheme.AtomPlainText:                 "PlainText",
		morpheme.AtomStringLiteralCandidate:    "StringLiteral",
		morpheme.AtomQuotedSpan:                "QuotedSpan",
		morpheme.AtomEscapeSequence:            "EscapeSequence",
		morpheme.AtomEntityReferenceCandidate:  "EntityRef",
		morpheme.AtomEncodedSpanCandidate:      "EncodedSpan",
		morpheme.AtomUnicodeCharClass:          "UnicodeClass",
		morpheme.AtomControlCharacter:          "ControlChar",
		morpheme.AtomBinarySpan:                "BinarySpan",
		morpheme.AtomInvalidEncoding:           "InvalidEncoding",
		morpheme.AtomLineBreak:                 "LineBreak",
		morpheme.AtomWhitespaceRun:             "WhitespaceRun",
		morpheme.AtomMixedScript:               "MixedScript",
	}
	if int(k) < len(names) && names[k] != "" {
		return names[k]
	}
	return fmt.Sprintf("Atom(%d)", k)
}

func atomFamilyName(f morpheme.AtomFamily) string {
	switch f {
	case morpheme.FamilyNumeric:
		return "Numeric"
	case morpheme.FamilyIdentifier:
		return "Identifier"
	case morpheme.FamilyOperator:
		return "Operator"
	case morpheme.FamilyDelimiter:
		return "Delimiter"
	case morpheme.FamilyQuoteString:
		return "QuoteString"
	case morpheme.FamilyTagMarkup:
		return "TagMarkup"
	case morpheme.FamilyTextEncoding:
		return "TextEncoding"
	case morpheme.FamilyControlInvalid:
		return "ControlInvalid"
	default:
		return "None"
	}
}

func boundaryStrengthName(s morpheme.BoundaryStrength) string {
	switch s {
	case morpheme.StrengthPhysicalChunk:
		return "PhysicalChunk"
	case morpheme.StrengthLexical:
		return "Lexical"
	case morpheme.StrengthSemantic:
		return "Semantic"
	case morpheme.StrengthStructural:
		return "Structural"
	case morpheme.StrengthTransport:
		return "Transport"
	default:
		return fmt.Sprintf("Strength(%d)", s)
	}
}

func boundaryKindNames(m morpheme.BoundaryMask) []string {
	table := []struct {
		bit  morpheme.BoundaryMask
		name string
	}{
		{morpheme.BoundWhitespace, "Whitespace"},
		{morpheme.BoundWhitespaceRun, "WhitespaceRun"},
		{morpheme.BoundLineBreak, "LineBreak"},
		{morpheme.BoundCommentCandidate, "Comment"},
		{morpheme.BoundString, "String"},
		{morpheme.BoundQuote, "Quote"},
		{morpheme.BoundIntraWord, "IntraWord"},
		{morpheme.BoundNumIdent, "NumIdentZeroGap"},
		{morpheme.BoundOperator, "Operator"},
		{morpheme.BoundBracket, "Bracket"},
		{morpheme.BoundTag, "Tag"},
		{morpheme.BoundControlChar, "ControlOrZWSP"},
		{morpheme.BoundUnicodeSeparator, "UnicodeSep"},
		{morpheme.BoundEncodingEscape, "EncodingEscape"},
		{morpheme.BoundDecodeLayerDelta, "DecodeLayerDelta"},
		{morpheme.BoundTypeChange, "TypeChange"},
		{morpheme.BoundParameter, "Parameter"},
		{morpheme.BoundHTTPField, "HTTPField"},
		{morpheme.BoundJSONContainer, "JSONContainer"},
		{morpheme.BoundDocRegion, "DocFenceRegion"},
		{morpheme.BoundEOF, "EOF"},
		{morpheme.BoundTruncation, "Truncation"},
		{morpheme.BoundUnparseable, "Unparseable"},
	}
	var out []string
	for _, it := range table {
		if m&it.bit != 0 {
			out = append(out, it.name)
		}
	}
	return out
}

func compositeKindName(k morpheme.CompositeKind) string {
	names := [...]string{
		morpheme.CompNone:               "None",
		morpheme.CompNumericComparison:  "NumericComparison",
		morpheme.CompBinaryComparison:   "BinaryComparison",
		morpheme.CompArithmeticExpr:     "ArithmeticExpr",
		morpheme.CompAssignmentExpr:     "AssignmentExpr",
		morpheme.CompFunctionCall:       "FunctionCall",
		morpheme.CompGroupExpr:          "GroupExpr",
		morpheme.CompMemberAccess:       "MemberAccess",
		morpheme.CompLogicalExpr:        "LogicalExpr",
		morpheme.CompPredicateFragment:  "PredicateFragment",
		morpheme.CompKeyValuePair:       "KeyValuePair",
		morpheme.CompElementStart:       "ElementStart",
		morpheme.CompClosedElement:      "ClosedElement",
		morpheme.CompPipelineChain:      "PipelineChain",
		morpheme.CompSubshellOrTemplate: "SubshellOrTemplate",
		morpheme.CompPathSequence:       "PathSequence",
		morpheme.CompClause:             "Clause",
	}
	if int(k) < len(names) && names[k] != "" {
		return names[k]
	}
	return fmt.Sprintf("Comp(%d)", k)
}

func fragmentKindName(k morpheme.FragmentKind) string {
	names := [...]string{
		morpheme.FragNone:                     "None",
		morpheme.FragCompleteExpression:       "CompleteExpression",
		morpheme.FragPartialExpression:        "PartialExpression",
		morpheme.FragOpenExpression:           "OpenExpression",
		morpheme.FragClosedExpression:         "ClosedExpression",
		morpheme.FragLeftOpenFragment:         "LeftOpenFragment",
		morpheme.FragRightOpenFragment:        "RightOpenFragment",
		morpheme.FragMissingOperand:           "MissingOperand",
		morpheme.FragMissingOperator:          "MissingOperator",
		morpheme.FragMissingTerminator:        "MissingTerminator",
		morpheme.FragUnmatchedDelimiter:       "UnmatchedDelimiter",
		morpheme.FragIncompleteCall:           "IncompleteCall",
		morpheme.FragIncompleteStatement:      "IncompleteStatement",
		morpheme.FragIsolatedPredicate:        "IsolatedPredicate",
		morpheme.FragDetachedAttribute:        "DetachedAttribute",
		morpheme.FragDetachedValue:            "DetachedValue",
		morpheme.FragEmbeddedLanguageFragment: "EmbeddedLanguageFragment",
		morpheme.FragAmbiguousFragment:        "AmbiguousFragment",
	}
	if int(k) < len(names) && names[k] != "" {
		return names[k]
	}
	return fmt.Sprintf("Frag(%d)", k)
}

func fragmentMaskNames(m morpheme.FragmentMask) []string {
	var out []string
	for k := morpheme.FragmentKind(1); k < morpheme.NumFragmentKinds; k++ {
		if m&(1<<uint(k)) != 0 {
			out = append(out, fragmentKindName(k))
		}
	}
	return out
}

func truthName(t morpheme.EvalTruth) string {
	switch t {
	case morpheme.TruthConstantTrue:
		return "ConstantTrue"
	case morpheme.TruthConstantFalse:
		return "ConstantFalse"
	case morpheme.TruthNull:
		return "Null"
	case morpheme.TruthInvalid:
		return "Invalid"
	case morpheme.TruthOverflow:
		return "Overflow"
	default:
		return "Unknown"
	}
}

func valRelName(r morpheme.ValueRelation) string {
	switch r {
	case morpheme.ValRelEqual:
		return "Equal"
	case morpheme.ValRelNotEqual:
		return "NotEqual"
	case morpheme.ValRelLess:
		return "Less"
	case morpheme.ValRelGreater:
		return "Greater"
	case morpheme.ValRelComparable:
		return "Comparable"
	case morpheme.ValRelNonComparable:
		return "NonComparable"
	case morpheme.ValRelNullOperand:
		return "NullOperand"
	case morpheme.ValRelDialectCoercion:
		return "DialectCoercion"
	default:
		return "Unknown"
	}
}

func languageName(id morpheme.LanguageID) string {
	names := [...]string{
		morpheme.LangSQL:        "SQL",
		morpheme.LangJavaScript: "JavaScript",
		morpheme.LangHTML:       "HTML",
		morpheme.LangShell:      "Shell",
		morpheme.LangJSON:       "JSON",
		morpheme.LangXML:        "XML",
		morpheme.LangTemplate:   "Template",
		morpheme.LangURLParams:  "URLParams",
		morpheme.LangLDAP:       "LDAP",
		morpheme.LangConfig:     "Config",
		morpheme.LangProseDoc:   "ProseDoc",
	}
	if int(id) < len(names) && names[id] != "" {
		return names[id]
	}
	return fmt.Sprintf("Lang(%d)", id)
}

type BatchSummary struct {
	Total     int                `json:"total"`
	ByOutcome map[string]int     `json:"by_outcome"`
	ByStep    map[TriageStep]int `json:"by_step"`
	Reports   []TriageReport     `json:"reports"`
}

func runBatchJSONL(path string, jsonOut bool, out io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sum := BatchSummary{
		ByOutcome: make(map[string]int),
		ByStep:    make(map[TriageStep]int),
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		row, ok, err := triage.DecodeJSONLCase(sc.Bytes(), lineNo)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNo, err)
		}
		if !ok {
			continue
		}
		item := CaseInput{ID: row.ID, Mode: row.Mode, Expected: row.Expected, Input: row.Input, Contrast: row.Contrast}
		rep := RunTriage(item)
		sum.Total++
		sum.ByOutcome[rep.Recommendation.OutcomeType]++
		sum.ByStep[rep.Recommendation.Step]++
		sum.Reports = append(sum.Reports, rep)
	}
	if err := sc.Err(); err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(sum)
	}

	fmt.Fprintf(out, "Batch Morpheme Triage Summary (%d cases):\n", sum.Total)
	fmt.Fprintf(out, "  Outcomes: %v\n", sum.ByOutcome)
	fmt.Fprintf(out, "  Steps   : %v\n\n", sum.ByStep)
	for _, r := range sum.Reports {
		if r.Recommendation.Step != Step1AlignedNoAction {
			printHumanReport(out, r)
		}
	}
	return nil
}

func main() {
	var (
		inputFlag    = flag.String("input", "", "Direct payload or request text to diagnose")
		fileFlag     = flag.String("file", "", "Path to raw payload or raw HTTP request file")
		jsonlFlag    = flag.String("jsonl", "", "Path to triage JSONL or secvec-corpus records.jsonl (raw_b64 supported)")
		modeFlag     = flag.String("mode", "payload", "Input framing mode: payload | query | form | json | http")
		expectedFlag = flag.String("expected", "", "Expected ground-truth label: attack | benign")
		contrastFlag = flag.String("contrast", "", "Minimal-edit contrast for the selected field (field value, not a request)")
		jsonFlag     = flag.Bool("json", false, "Emit structured JSON report")
	)
	flag.Parse()

	if *jsonlFlag != "" {
		if err := runBatchJSONL(*jsonlFlag, *jsonFlag, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "secvec-morpheme-triage: %v\n", err)
			os.Exit(1)
		}
		return
	}

	rawInput := *inputFlag
	if *fileFlag != "" {
		b, err := os.ReadFile(*fileFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "secvec-morpheme-triage: read %s: %v\n", *fileFlag, err)
			os.Exit(1)
		}
		rawInput = string(b)
	} else if rawInput == "" && flag.NArg() > 0 {
		rawInput = strings.Join(flag.Args(), " ")
	}

	if rawInput == "" {
		fmt.Fprintln(os.Stderr, "usage: secvec-morpheme-triage -input <payload> [-mode payload|query|form|json|http] [-expected attack|benign] [-contrast <other>] [-json]")
		os.Exit(2)
	}

	rep := RunTriage(CaseInput{
		Mode:     *modeFlag,
		Expected: *expectedFlag,
		Input:    rawInput,
		Contrast: *contrastFlag,
	})
	if *jsonFlag {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	printHumanReport(os.Stdout, rep)
}
