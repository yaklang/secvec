package secvec

import (
	"fmt"
	"slices"
	"sort"
	"sync"

	"github.com/yaklang/secvec/vecplan"
)

// ChainPolicy controls how stages in a serial Chain short-circuit or cascade across resolutions.
type ChainPolicy uint8

const (
	// PolicyStopOnAttack stops immediately when a stage reports a confident attack verdict.
	PolicyStopOnAttack ChainPolicy = iota
	// PolicyCascade (CascadeFunnel) short-circuits ultra-confident clean scalars or unmistakable
	// high-confidence attacks at 64d, while escalating gray-zone or context-sensitive vectors
	// (such as natural-prose fields carrying SQL/JS words) to 128d / 256d stages for disambiguation!
	PolicyCascade
	// PolicyRunAll executes every stage in series and selects the highest-resolution / highest-priority verdict.
	PolicyRunAll
)

// StageResult records one stage's judgment in a serial Chain.
type StageResult struct {
	StageName  string     `json:"stage_name"`
	Prediction Prediction `json:"prediction"`
}

// ChainVerdict is the combined result of running a vector through a serial Chain of stages.
type ChainVerdict struct {
	Final  Prediction    `json:"final"`
	Stages []StageResult `json:"stages"`
}

// Stage is a single synchronous processing step in a serial Chain (accepting 64d, 128d, or 256d slices).
type Stage interface {
	Name() string
	EvaluateSlice(rawVec []float32) (pred Prediction, stop bool)
}

// ModelStage wraps a dynamic-dimension *Model (64d, 128d, or 256d) as a serial Stage.
type ModelStage struct {
	StageLabel      string
	Model           *Model
	AttackThreshold float32 // Minimum confidence to treat attack verdict as authoritative (default 0.52)
	ShortCircuitAtk float32 // High-confidence threshold for immediate 64d short-circuit (default 0.90)
	ShortCircuitBen float32 // High-confidence threshold for immediate 64d benign exit (default 0.90)
}

func (s *ModelStage) Name() string {
	if s.StageLabel != "" {
		return s.StageLabel
	}
	return "model_stage"
}

func (s *ModelStage) EvaluateSlice(rawVec []float32) (Prediction, bool) {
	return s.evaluateSliceCore(rawVec, nil, true)
}

func (s *ModelStage) EvaluateSliceFast(rawVec []float32) (Prediction, bool) {
	return s.evaluateSliceCore(rawVec, nil, false)
}

func (s *ModelStage) evaluateSliceCore(rawVec []float32, payload []byte, withExplain bool) (Prediction, bool) {
	if s.Model == nil {
		return Prediction{IsOOD: true, Tier: TierBenign}, false
	}
	pred := s.Model.predictWithPayload(rawVec, payload, withExplain, true)
	return pred, s.fastStop(rawVec, pred)
}

func (s *ModelStage) fastStop(rawVec []float32, pred Prediction) bool {
	if s.Model == nil {
		return false
	}
	mDim := s.Model.effectiveDim()
	scAtk := s.ShortCircuitAtk
	if scAtk <= 0 {
		scAtk = 0.90
	}
	scBen := s.ShortCircuitBen
	if scBen <= 0 {
		scBen = 0.90
	}

	// If input carries Tier-2 benign prose/JS/code/article/URI/struct suppressors ([76..81]) and a 64d stage flagged an attack,
	// DO NOT short-circuit at 64d — let the 128d context-aware stage arbitrate and suppress false positives!
	hasTier2Suppressor := len(rawVec) >= DimPVec2x && hasAnyTier2Suppressor(rawVec)

	if mDim == DimPVec && hasTier2Suppressor && pred.IsAttack {
		return false
	}
	if pred.IsAttack && pred.Confidence >= scAtk {
		return true
	}
	if !pred.IsAttack && !pred.IsOOD && pred.Confidence >= scBen && pred.AttackProb < 0.12 {
		return true
	}
	return false
}

// hasAnyTier2Suppressor reports whether any Tier-2 benign context suppressor ([76..81]:
// prose, minified JS, engineering source code, article/HTML, safe URI, clean JSON/struct) is active.
func hasAnyTier2Suppressor(v []float32) bool {
	if len(v) < DimPVec2x {
		return false
	}
	for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
		if v[d] > 0.45 {
			return true
		}
	}
	return false
}

// FastScalarGate short-circuits strictly clean numeric scalars and standard UUIDs in < 0.1 µs.
type FastScalarGate struct{}

func (FastScalarGate) Name() string { return "fast_scalar_gate" }

func (g FastScalarGate) EvaluateSliceFast(v []float32) (Prediction, bool) {
	return g.evaluateFast(v, false)
}

func (g FastScalarGate) EvaluateSlice(v []float32) (Prediction, bool) {
	return g.evaluateFast(v, true)
}

func (FastScalarGate) evaluateFast(v []float32, withExplain bool) (Prediction, bool) {
	if len(v) < DimPVec {
		return Prediction{IsOOD: true, Tier: TierBenign}, false
	}
	if v[DimNumericPurity] >= 0.99 && v[DimQuoteImbalance] == 0 && v[DimSymbolDensity] == 0 {
		meta := LookupClassMeta(ClassBenignNumeric)
		p := Prediction{
			Label:           meta.Name,
			CNName:          meta.CNName,
			CNDescription:   meta.CNDescription,
			Meta:            meta,
			Confidence:      0.99,
			Tier:            TierBenign,
			ProtoSimilarity: 1.0,
			EvaluatedDim:    DimPVec,
		}
		if withExplain {
			p.ExplanationCN = "[正常 · T0_Benign] 99.0% 概率为 正常数值标量（纯数字快速门控直通放行）"
		}
		return p, true
	}
	if v[DimHashLike] >= 0.98 && v[DimSymbolRichness] <= 0.10 && v[DimQuoteImbalance] == 0 {
		meta := LookupClassMeta(ClassBenignHashUUID)
		p := Prediction{
			Label:           meta.Name,
			CNName:          meta.CNName,
			CNDescription:   meta.CNDescription,
			Meta:            meta,
			Confidence:      0.98,
			Tier:            TierBenign,
			ProtoSimilarity: 0.99,
			EvaluatedDim:    DimPVec,
		}
		if withExplain {
			p.ExplanationCN = "[正常 · T0_Benign] 98.0% 概率为 标准哈希或 UUID（哈希特征快速门控直通放行）"
		}
		return p, true
	}
	return Prediction{IsOOD: true, Tier: TierBenign}, false
}

// Chain executes multiple multi-resolution Stages strictly in series on a single goroutine.
type Chain struct {
	Policy ChainPolicy
	Stages []Stage
}

// NewChain constructs a serial classification Chain.
func NewChain(policy ChainPolicy, stages ...Stage) *Chain {
	return &Chain{Policy: policy, Stages: stages}
}

// Append adds another Stage to the end of the serial Chain.
func (c *Chain) Append(stage Stage) {
	c.Stages = append(c.Stages, stage)
}

// RunPayload executes single-pass PVec2x embedding & multi-resolution cascade evaluation:
// FastScalarGate and high-confidence 64d Stage-1 verdicts short-circuit immediately (unless Tier-2
// benign suppressors require 128d context arbitration), without ever scanning the payload twice!
func (c *Chain) RunPayload(raw []byte) (PVec, ChainVerdict) {
	var signal lexicalSignal
	p2, keys, extension := c.payloadColumns(raw, &signal)
	p1 := p2.ToPVec()
	if len(c.Stages) == 0 {
		return p1, ChainVerdict{}
	}
	return p1, c.runAcquired(p2[:], keys, extension)
}

// RunPayloadFast executes single-pass PVec2x embedding and zero-allocation fast cascade verdict,
// returning direct CWE, Chinese name/description, Confidence, Credibility, and Tier without TopK/TopDrivers.
func (c *Chain) RunPayloadFast(raw []byte) (PVec, Prediction) {
	var signal lexicalSignal
	p2, keys, extension := c.payloadColumns(raw, &signal)
	p1 := p2.ToPVec()
	if len(c.Stages) == 0 {
		return p1, Prediction{IsOOD: true, Tier: TierBenign}
	}
	return p1, c.runAcquiredFast(p2[:], keys, extension)
}

// RunPayload2x embeds raw payload bytes into PVec2x and runs the serial Chain.
func (c *Chain) RunPayload2x(raw []byte) (PVec2x, ChainVerdict) {
	var signal lexicalSignal
	p2, keys, extension := c.payloadColumns(raw, &signal)
	return p2, c.runAcquired(p2[:], keys, extension)
}

// RunVec evaluates a 64d PVec serially across stages (v1 compatible).
func (c *Chain) RunVec(rawVec PVec) ChainVerdict {
	return c.RunSlice(rawVec[:])
}

// RunVec2x evaluates a 128d PVec2x serially across stages.
func (c *Chain) RunVec2x(rawVec PVec2x) ChainVerdict {
	return c.RunSlice(rawVec[:])
}

// RunVec2xFast evaluates a 128d PVec2x serially across stages with zero heap allocations.
func (c *Chain) RunVec2xFast(rawVec PVec2x) Prediction {
	return c.RunSliceFast(rawVec[:])
}

// RunVec4x evaluates a 256d PVec4x serially across stages.
func (c *Chain) RunVec4x(rawVec PVec4x) ChainVerdict {
	return c.RunSlice(rawVec[:])
}

// RunSliceFast runs the serial cascade without allocating StageResult slices, TopK, TopDrivers, or ExplanationCN strings.
func (c *Chain) RunSliceFast(rawVec []float32) Prediction {
	return c.runSliceFast(rawVec, nil)
}

func (c *Chain) runSliceFast(rawVec []float32, payload []byte) Prediction {
	var signal lexicalSignal
	keys, ext := c.independentKeys(payload, &signal)
	return c.runAcquiredFast(rawVec, keys, ext)
}
func (c *Chain) runAcquiredFast(rawVec []float32, keys *lexicalSignal, ext []byte) Prediction {
	if len(c.Stages) == 0 {
		return Prediction{IsOOD: true, Tier: TierBenign}
	}
	var best Prediction
	hasBest := false

	for _, st := range c.Stages {
		var pred Prediction
		var wantStop bool
		switch s := st.(type) {
		case *ModelStage:
			pred, wantStop = s.evaluateAcquired(rawVec, keys, ext, false)
		case FastScalarGate:
			pred, wantStop = s.EvaluateSliceFast(rawVec)
		case *FastScalarGate:
			pred, wantStop = s.EvaluateSliceFast(rawVec)
		default:
			cp := make([]float32, len(rawVec))
			copy(cp, rawVec)
			pred, wantStop = st.EvaluateSlice(cp)
		}
		if pred.Label != "" {
			if !hasBest || selectCascadeWinner(pred, best) {
				best = pred
				hasBest = true
			}
		}
		if c.stops(pred, wantStop) {
			return pred
		}
	}
	if hasBest {
		return best
	}
	return Prediction{IsOOD: true, Tier: TierBenign}
}

// RunSlice evaluates any 64d/128d/256d vector slice across configured stages serially.
func (c *Chain) RunSlice(rawVec []float32) ChainVerdict {
	return c.runSlice(rawVec, nil)
}

func (c *Chain) runSlice(rawVec []float32, payload []byte) ChainVerdict {
	var signal lexicalSignal
	keys, ext := c.independentKeys(payload, &signal)
	return c.runAcquired(rawVec, keys, ext)
}
func (c *Chain) runAcquired(rawVec []float32, keys *lexicalSignal, ext []byte) ChainVerdict {
	var out ChainVerdict
	if len(c.Stages) == 0 {
		return out
	}
	var best Prediction
	hasBest := false

	for _, st := range c.Stages {
		var pred Prediction
		var wantStop bool
		if ms, ok := st.(*ModelStage); ok {
			pred, wantStop = ms.evaluateAcquired(rawVec, keys, ext, true)
		} else {
			pred, wantStop = st.EvaluateSlice(rawVec)
		}
		stopNow := c.stops(pred, wantStop)
		if pred.Label != "" {
			if stopNow && len(out.Stages) == 0 {
				out.Stages = []StageResult{{
					StageName:  st.Name(),
					Prediction: pred,
				}}
				out.Final = pred
				return out
			}
			if out.Stages == nil {
				out.Stages = make([]StageResult, 0, len(c.Stages))
			}
			out.Stages = append(out.Stages, StageResult{
				StageName:  st.Name(),
				Prediction: pred,
			})
			if !hasBest || selectCascadeWinner(pred, best) {
				best = pred
				hasBest = true
			}
		}
		if stopNow {
			out.Final = pred
			return out
		}
	}
	if hasBest {
		out.Final = best
	}
	return out
}

func (c *Chain) stops(pred Prediction, requested bool) bool {
	switch c.Policy {
	case PolicyStopOnAttack:
		return pred.IsAttack && (requested || pred.Confidence >= 0.52)
	case PolicyCascade:
		return requested
	}
	return false
}

// selectCascadeWinner prefers custom non-OOD detections and higher-dimensional (128d/256d)
// context-aware refinements over coarse 64d guesses, allowing 128d to suppress 64d false positives!
func selectCascadeWinner(cand, cur Prediction) bool {
	if cand.IsOOD && !cur.IsOOD {
		return false
	}
	if !cand.IsOOD && cur.IsOOD {
		return true
	}
	// If candidate comes from a strictly higher-resolution model (e.g. 128d vs 64d) with solid confidence,
	// trust the higher-resolution stage (crucial for 128d context false-positive suppression!).
	if cand.EvaluatedDim > cur.EvaluatedDim && (cand.Confidence >= 0.50 || (!cand.IsAttack && cur.IsAttack && cand.AttackProb < 0.50)) {
		return true
	}
	if cand.EvaluatedDim == cur.EvaluatedDim {
		if cand.IsAttack && !cur.IsAttack {
			return cand.Confidence >= 0.50
		}
		if !cand.IsAttack && cur.IsAttack {
			return false
		}
	}
	return cand.Confidence > cur.Confidence
}

// AttackerRole categorizes the real-time WAF/NDR threat actor posture ("Who is attacking?").
const (
	RoleBenignClient     = "BenignClient"     // Normal browser, mobile app, or high-QPS microservice/SPA
	RoleWAFExploitActor  = "WAFExploitActor"  // Active L7 payload / WAF header-bypass exploit actor
	RoleHighFreqScanner  = "HighFreqScanner"  // High-QPS directory/API scanner, error storm, or param fuzzer (SQLMap/ffuf/Nuclei)
	RoleBruteForceActor  = "BruteForceActor"  // Credential stuffing / sustained auth failure actor
	RoleWebShellImplant  = "WebShellImplant"  // Compromised endpoint / encrypted WebShell / C2 beacon / DNS tunnel / data exfil
	RoleStealthAIAgent   = "StealthAIAgent"   // Autonomous LLM pentest agent (think-time + response clue following)
	RoleRawProtoIntruder = "RawProtoIntruder" // L4 binary protocol exploit / evasion fragmentation / SlowDoS
)

// AttackerProfile fuses L7 Payload, HTTP Interaction (WAF), and L4/Session/Wire (NDR) signals
// to answer "Who is attacking right now, at what confidence, and why?" while protecting high-QPS benign traffic.
type AttackerProfile struct {
	IsAttacker     bool     `json:"is_attacker"`
	Score          float32  `json:"score"`             // [0..1] calibrated WAF+NDR composite attacker score
	Role           string   `json:"role"`              // Primary threat actor role (Role*)
	RoleCN         string   `json:"role_cn,omitempty"` // 中文风险主体角色描述
	PrimaryAttack  string   `json:"primary_attack"`    // Top CWE/Payload/Traffic/Wire threat class
	CWE            string   `json:"cwe,omitempty"`     // 主威胁关联 CWE 编号
	AttackID       string   `json:"attack_id,omitempty"`
	SummaryCN      string   `json:"summary_cn,omitempty"` // 一句话中文攻击源置信度研判摘要
	HighFrequency  bool     `json:"high_frequency"`       // True when high-QPS fuzzing / error storm / burst scanning is active
	SpoofedClient  bool     `json:"spoofed_client"`       // True when HTTP User-Agent claims browser while TLS JA3/session behavior is headless
	ExploitSuccess bool     `json:"exploit_success"`      // True when response confirms command echo, secret/.env leak, SQL stack dump, or WebShell 200
	Reasons        []string `json:"reasons,omitempty"`    // White-box attribution evidence for SOC/WAF blocking
}

func roleLabelCN(role string) string {
	switch role {
	case RoleWAFExploitActor:
		return "L7 Web 漏洞利用攻击源"
	case RoleHighFreqScanner:
		return "高频目录测绘与参数爆破扫描器"
	case RoleBruteForceActor:
		return "凭据暴力破解与撞库攻击源"
	case RoleWebShellImplant:
		return "疑似失陷 WebShell / C2 远控节点"
	case RoleStealthAIAgent:
		return "自主 AI 渗透智能体探测源"
	case RoleRawProtoIntruder:
		return "L4 原生协议利用与分片逃逸源"
	default:
		return "正常合法客户端"
	}
}

// ParamHit pairs an HTTP parameter slot with its Payload classification verdict.
type ParamHit struct {
	Location ParamLocation `json:"location"`
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Verdict  Prediction    `json:"verdict"`
}

// FlowAnalysisReport is the complete multi-tier serial analysis of an HTTP + optional Wire transaction.
type FlowAnalysisReport struct {
	Dissection      FlowDissection  `json:"dissection"`
	Vec4x           *PVec4x         `json:"vec_4x,omitempty"`           // Populated when WireInput is supplied
	ParamHits       []ParamHit      `json:"param_hits,omitempty"`       // Parameters flagged as attack
	TopPayload      Prediction      `json:"top_payload"`                // Highest-risk parameter or aggregated payload verdict
	RequestVerdict  Prediction      `json:"request_verdict,omitempty"`  // RequestClass verdict (128d)
	ResponseVerdict Prediction      `json:"response_verdict,omitempty"` // ResponseClass verdict (128d)
	TrafficVerdict  Prediction      `json:"traffic_verdict,omitempty"`  // Bidirectional TrafficClass verdict (128d)
	WireVerdict     Prediction      `json:"wire_verdict,omitempty"`     // L4/TLS/Session/RawProto WireClass verdict (256d)
	Attacker        AttackerProfile `json:"attacker"`                   // Real-time WAF + NDR attacker attribution ("Who is attacking?")
}

// Engine bundles the multi-resolution CascadeFunnel payload chain (64d -> 128d)
// together with the 128d HTTP Request/Response/Traffic models and 256d Transport WireModel.
type Engine struct {
	PayloadChain  *Chain
	RequestModel  *Model
	ResponseModel *Model
	TrafficModel  *Model
	WireModel     *Model
}

// NewDefaultEngine initializes a ready-to-use multi-tier Engine backed by embedded prebuilt models:
//   - Stage 1: FastScalarGate + 64d Core Payload Model
//   - Stage 2: 128d Extended Payload + HTTP Context Model (context disambiguation & hard-neg suppression)
//   - HTTP Models: 128d RequestClass, ResponseClass, TrafficClass
//   - Stage 3: 256d Transport/TLS/Session/Raw-Proto WireClass Model
func NewDefaultEngine() (*Engine, error) {
	pm64, err := DefaultPayloadModel64()
	if err != nil {
		return nil, err
	}
	pm128, err := DefaultPayloadModel()
	if err != nil {
		return nil, err
	}
	reqM, err := DefaultRequestModel()
	if err != nil {
		return nil, err
	}
	respM, err := DefaultResponseModel()
	if err != nil {
		return nil, err
	}
	tfcM, err := DefaultTrafficModel()
	if err != nil {
		return nil, err
	}
	wireM, err := DefaultWireModel()
	if err != nil {
		return nil, err
	}

	chain := NewChain(
		PolicyCascade,
		FastScalarGate{},
		&ModelStage{
			StageLabel:      "stage1_pvec_64d",
			Model:           pm64,
			ShortCircuitAtk: 0.92,
			ShortCircuitBen: 0.92,
		},
		&ModelStage{
			StageLabel:      "stage2_pvec2x_128d",
			Model:           pm128,
			ShortCircuitAtk: 0.55,
			ShortCircuitBen: 0.60,
		},
	)
	return &Engine{
		PayloadChain:  chain,
		RequestModel:  reqM,
		ResponseModel: respM,
		TrafficModel:  tfcM,
		WireModel:     wireM,
	}, nil
}

// AnalyzePayload embeds and classifies a bare payload through the 64d -> 128d CascadeFunnel.
func (e *Engine) AnalyzePayload(raw []byte) (PVec, Prediction) {
	return e.AnalyzePayloadSlice(raw)
}

// AnalyzePayloadFast embeds and classifies a bare payload through the zero-alloc 64d -> 128d
// CascadeFunnel fast path, returning direct CWE, Chinese label/description, Confidence, Credibility, and Tier.
func (e *Engine) AnalyzePayloadFast(raw []byte) (PVec, Prediction) {
	return e.PayloadChain.RunPayloadFast(raw)
}

func (e *Engine) AnalyzePayloadSlice(raw []byte) (PVec, Prediction) {
	v, cv := e.PayloadChain.RunPayload(raw)
	return v, cv.Final
}

// AnalyzeHTTP performs single-pass HTTP dissection, serial 64d->128d parameter inspection
// (using each parameter's HTTP-enriched PVec2x), and Request/Response/Traffic classification.
func (e *Engine) AnalyzeHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowAnalysisReport {
	return e.AnalyzeFullStack(rawReq, rawResp, meta, nil)
}

func excludeClient(p *ParamSlot) bool {
	return p.Location == LocHeader && p.Name == "user-agent" && !vecplan.ReadHeaderCues(p.Value).Client()
}

// RunFieldFast predicts a single already projected field, retaining the
// lexical input for model heads that use it.
func (c *Chain) RunFieldFast(field *ParamSlot) Prediction {
	if c == nil || field == nil {
		return Prediction{IsOOD: true, Tier: TierBenign}
	}
	return c.runSliceFast(field.Vec2x[:], []byte(field.Value))
}

// ScreenHTTPFields evaluates a batch of projected values in source order.
// A false return means the chain cannot be batched and no callbacks ran.
// Excluded metadata is explicitly marked. No pooled storage is returned.
func (c *Chain) ScreenHTTPFields(fields []ParamSlot, emit func(index int, admitted bool, verdict Prediction)) bool {
	if c == nil {
		return false
	}
	w := c.batchFields(fields)
	if w == nil {
		return false
	}
	defer w.release()
	if emit != nil {
		for i, v := range w.out {
			emit(i, !w.excluded(i), v)
		}
	}
	return true
}

func (w *httpScreenWorkspace) excluded(i int) bool {
	return len(w.skipped) > 0 && w.skipped[i>>6]&(uint64(1)<<uint(i&63)) != 0
}

type httpScreenWorkspace struct {
	skipped     []uint64
	out, scores []Prediction
	active      []int
	vectors     []PVec2x
	columns     fieldKeyRows
	ordered     [][]uint16
}

var httpScreenPool = sync.Pool{New: func() any { return new(httpScreenWorkspace) }}

func (w *httpScreenWorkspace) release() {
	if cap(w.out) > 256 || cap(w.columns.arena) > 1<<19 {
		return
	}
	clear(w.out)
	clear(w.scores)
	clear(w.ordered)
	w.columns.reset(0)
	httpScreenPool.Put(w)
}

// Batch only built-in, side-effect-free stages. Custom stages retain their
// parameter-by-parameter execution order, including rich evaluation of hits.
func (c *Chain) batchFields(params []ParamSlot) *httpScreenWorkspace {
	return c.scoreColumns(params, nil)
}

func (c *Chain) scoreColumns(params []ParamSlot, columns *fieldKeyRows) *httpScreenWorkspace {
	if len(params) < 2 || len(c.Stages) == 0 {
		return nil
	}
	for _, st := range c.Stages {
		switch st.(type) {
		case *ModelStage, FastScalarGate, *FastScalarGate:
		default:
			return nil
		}
	}
	w := httpScreenPool.Get().(*httpScreenWorkspace)
	n := len(params)
	if columns == nil {
		columns = &w.columns
		columns.reset(n)
		if ordered, _ := c.headDemand(); ordered {
			for i := range params {
				columns.acquire(i, params[i].Value)
			}
		}
	}
	w.out = slices.Grow(w.out[:0], n)[:n]
	w.scores = slices.Grow(w.scores[:0], n)[:n]
	w.active = slices.Grow(w.active[:0], n)
	w.vectors = slices.Grow(w.vectors[:0], n)
	out, active, vectors := w.out, w.active, w.vectors
	// Admission belongs to the field identity, including duplicate values.
	// Allocate an exclusion mask only for batches with omitted metadata.
	w.skipped = w.skipped[:0]
	for i := range params {
		if excludeClient(&params[i]) {
			if len(w.skipped) == 0 {
				words := (n + 63) / 64
				w.skipped = slices.Grow(w.skipped, words)[:words]
				clear(w.skipped)
			}
			w.skipped[i>>6] |= uint64(1) << uint(i&63)
			continue
		}
		active = append(active, i)
		vectors = append(vectors, params[i].Vec2x)
	}
	scores := w.scores[:len(active)]
	for _, st := range c.Stages {
		if len(active) == 0 {
			break
		}
		ms, isModel := st.(*ModelStage)
		batchModel := isModel
		if isModel {
			switch {
			case ms.Model == nil || ms.Model.lexical == nil:
				ms.Model.PredictFast2xBatch(vectors, scores)
			default:
				_, builtin := ms.Model.lexical.(*quantizedLexical)
				batchModel = builtin && ms.Model.canFuseFastVerdicts()
				if batchModel {
					// Send only the keys for the current survivors. The
					// original slot indexes survive stage compaction.
					w.ordered = slices.Grow(w.ordered[:0], n)[:n]
					for j, i := range active {
						w.ordered[j] = columns.rows[i]
					}
					ms.Model.predictKeyBatch(vectors, scores, w.ordered[:len(active)])
				}
			}
		}
		next := 0
		for j, i := range active {
			var v Prediction
			var stop bool
			if batchModel {
				v = scores[j]
				stop = ms.fastStop(vectors[j][:], v)
			} else if isModel {
				var signal lexicalSignal
				ordered := ms.Model.usesOrderedKeys()
				keys, ext := columns.observation(i, params[i].Value, ordered, !ordered, &signal)
				v, stop = ms.evaluateAcquired(vectors[j][:], keys, ext, false)
			} else {
				v, stop = (FastScalarGate{}).EvaluateSliceFast(vectors[j][:])
			}
			if c.stops(v, stop) {
				out[i] = v
				continue
			}
			if v.Label != "" && (out[i].Label == "" || selectCascadeWinner(v, out[i])) {
				out[i] = v
			}
			active[next] = i
			if next != j {
				vectors[next] = vectors[j]
			}
			next++
		}
		active, vectors = active[:next], vectors[:next]
	}
	for _, i := range active {
		if out[i].Label == "" {
			out[i] = Prediction{IsOOD: true, Tier: TierBenign}
		}
	}
	return w
}

// A custom projector needs owned input, even in a mixed chain. Leave
// decisions from custom stages and projectors to the caller's policy.
func (c *Chain) httpLexicalModel() (model *Model, builtIn bool) {
	builtIn = true
	for _, stage := range c.Stages {
		switch s := stage.(type) {
		case FastScalarGate, *FastScalarGate:
		case *ModelStage:
			if s.Model == nil || s.Model.lexical == nil {
				builtIn = false
				continue
			}
			model = s.Model
			if _, ok := model.lexical.(*quantizedLexical); !ok {
				return model, false
			}
		default:
			builtIn = false
		}
	}
	return model, builtIn
}

// AnalyzeFullStack runs the complete 3-tier CascadeFunnel across L7 Payload (64d),
// HTTP Application Context (128d PVec2x), and Transport/TLS/Session/Raw-Protocol (256d PVec4x).
func (e *Engine) AnalyzeFullStack(rawReq, rawResp []byte, meta FlowMeta, wire *WireInput) FlowAnalysisReport {
	return e.analyzeRequest(rawReq, rawResp, meta, wire, nil)
}

func (e *Engine) analyzeRequest(rawReq, rawResp []byte, meta FlowMeta, wire *WireInput, views *httpParamViews) FlowAnalysisReport {
	var keys *parameterKeys
	if e.PayloadChain != nil {
		if enabled, _ := e.PayloadChain.headDemand(); enabled {
			keys = parameterKeysPool.Get().(*parameterKeys)
			keys.begin()
			defer keys.release()
		}
	}
	fd := dissectHTTPColumns(rawReq, rawResp, meta, views, keys)
	var fields []httpFieldMeta
	if views != nil {
		fields = views.fields
	}
	var columns *fieldKeyRows
	if keys != nil {
		keys.complete(fd.Params)
		columns = &keys.columns
	}
	rep := FlowAnalysisReport{Dissection: fd}

	if e.PayloadChain != nil {
		_, builtIn := e.PayloadChain.httpLexicalModel()
		ordered, custom := e.PayloadChain.headDemand()
		var bestAtk, bestBenignFast, bestEvalFast Prediction
		bestBenignIdx, bestEvalIdx := -1, -1
		hasAtk := false
		batch := e.PayloadChain.scoreColumns(fd.Params, columns)
		if batch != nil {
			defer batch.release()
		}
		score := func(i int, rich bool) Prediction {
			p := &fd.Params[i]
			var signal lexicalSignal
			keys, ext := columns.observation(i, p.Value, ordered, custom, &signal)
			if rich {
				return e.PayloadChain.runAcquired(p.Vec2x[:], keys, ext).Final
			}
			return e.PayloadChain.runAcquiredFast(p.Vec2x[:], keys, ext)
		}
		var metadata httpMetadata
		mark := func(idx int, decision httpFieldDecision) {
			if fields != nil {
				fields[idx].decision = decision
			}
		}
		for idx := range fd.Params {
			p := &fd.Params[idx]
			if batch != nil && batch.excluded(idx) || batch == nil && excludeClient(p) {
				mark(idx, fieldExcluded)
				continue
			}
			// Zero-alloc fast screening across parameters; build rich TopK/TopDrivers/ExplanationCN only for hits & winning TopPayload!
			var verdict Prediction
			if batch != nil {
				verdict = batch.out[idx]
			} else {
				verdict = score(idx, false)
			}
			// Resolve typed HTTP values before ranking, so a rejected hit
			// cannot reappear as the fallback TopPayload on a single field.
			if verdict.IsAttack && builtIn && metadata.matches(p, verdict.Label, &fd, rawReq) {
				metadata.found = true
				mark(idx, fieldExcluded)
				continue
			}
			if bestEvalIdx < 0 || verdict.Confidence > bestEvalFast.Confidence {
				bestEvalFast = verdict
				bestEvalIdx = idx
			}
			if !verdict.IsAttack {
				if bestBenignIdx < 0 || verdict.AttackProb > bestBenignFast.AttackProb {
					bestBenignFast = verdict
					bestBenignIdx = idx
				}
			} else if verdict.Confidence >= 0.48 {
				// Browser Referer headers carry the previous page URL (often containing ?redirectUrl=https://...
				// during normal SSO/OAuth navigation). Still inspect Referer for all injection classes (SQLi/XSS/JNDI/CMDi/etc.),
				// but suppress pure OpenRedirect hits on clean https:// Referers without OAST/spoof markers.
				if p.Location == LocHeader && p.Name == "referer" && verdict.Label == ClassOpenRedirect &&
					!vecplan.ReadHeaderCues(p.Value).Navigation() {
					mark(idx, fieldExcluded)
					continue
				}
				fullVerdict := score(idx, true)
				mark(idx, fieldHit)
				rep.ParamHits = append(rep.ParamHits, ParamHit{
					Location: p.Location,
					Name:     p.Name,
					Value:    p.Value,
					Verdict:  fullVerdict,
				})
				if !hasAtk || fullVerdict.Confidence > bestAtk.Confidence {
					bestAtk = fullVerdict
					hasAtk = true
				}
			}
		}
		if len(rep.ParamHits) > 1 {
			sort.SliceStable(rep.ParamHits, func(i, j int) bool {
				return rep.ParamHits[i].Verdict.Confidence > rep.ParamHits[j].Verdict.Confidence
			})
		}
		if hasAtk {
			rep.TopPayload = bestAtk
		} else if bestBenignIdx >= 0 {
			rep.TopPayload = score(bestBenignIdx, true)
		} else if bestEvalIdx >= 0 {
			rep.TopPayload = score(bestEvalIdx, true)
		} else if metadata.found {
			meta := LookupClassMeta(ClassBenignStructured)
			rep.TopPayload = Prediction{
				Label: meta.Name, Meta: meta, CNName: meta.CNName, CNDescription: meta.CNDescription,
				Tier: TierBenign, EvaluatedDim: DimPVec2x,
				ExplanationCN: "[正常 · T0_Benign] 已识别的 HTTP 结构化字段",
			}
		} else if len(fd.Params) > 0 {
			meta := LookupClassMeta(ClassBenignAlphaIdent)
			rep.TopPayload = Prediction{
				Label:           meta.Name,
				CNName:          meta.CNName,
				CNDescription:   meta.CNDescription,
				ExplanationCN:   "[正常 · T0_Benign] 95.0% 概率为 正常字母标识符：" + meta.CNDescription,
				Meta:            meta,
				Confidence:      0.95,
				Tier:            TierBenign,
				ProtoSimilarity: 0.95,
				EvaluatedDim:    DimPVec2x,
			}
		} else if wire != nil && len(wire.RawPayload) > 0 {
			_, cv := e.PayloadChain.RunPayload(wire.RawPayload)
			rep.TopPayload = cv.Final
		}
	}

	if len(rawReq) > 0 && e.RequestModel != nil {
		rep.RequestVerdict = e.RequestModel.Predict2x(fd.Vec2x)
	}
	if len(rawResp) > 0 && e.ResponseModel != nil {
		rep.ResponseVerdict = e.ResponseModel.Predict2x(fd.Vec2x)
	}
	if e.TrafficModel != nil && (len(rawReq) > 0 || len(rawResp) > 0) {
		rep.TrafficVerdict = e.TrafficModel.Predict2x(fd.Vec2x)
	}

	if wire != nil {
		rawSeed := rawReq
		if len(rawSeed) == 0 {
			rawSeed = wire.RawPayload
		}
		var v4 PVec4x
		if len(rawReq) == 0 && len(rawResp) == 0 && len(wire.RawPayload) > 0 {
			v4 = EmbedWire4x(nil, nil, meta, wire)
		} else {
			v4 = Upgrade2xWithWire(fd.Vec2x, wire, rawSeed)
		}
		rep.Vec4x = &v4
		if e.WireModel != nil {
			rep.WireVerdict = e.WireModel.Predict4x(v4)
		}
	}

	rep.Attacker = ProfileAttacker(&rep)
	return rep
}

// ProfileAttacker synthesizes L7 Payload, HTTP WAF context, and 256d NDR session/wire features
// into a deterministic AttackerProfile ("Who is attacking?"), ensuring high-QPS benign SPA browsers
// and microservices are never falsely flagged as scanners.
func ProfileAttacker(rep *FlowAnalysisReport) AttackerProfile {
	prof := AttackerProfile{
		Role: RoleBenignClient,
	}
	if rep == nil {
		return prof
	}
	v2 := rep.Dissection.Vec2x
	var maxScore float32
	var bonus float32
	rolePriority := 0
	setRole := func(r string, prio int, primary string, sc float32) {
		if sc > maxScore {
			maxScore = sc
		}
		if prio > rolePriority {
			rolePriority = prio
			prof.Role = r
		}
		if primary != "" && (prof.PrimaryAttack == "" || prio >= rolePriority) {
			prof.PrimaryAttack = primary
		}
	}

	// 1. L7 Payload & WAF Header Evasion / WebShell Interaction
	if rep.TopPayload.IsAttack && rep.TopPayload.Confidence >= 0.48 {
		sc := 0.58 + 0.38*rep.TopPayload.Confidence
		setRole(RoleWAFExploitActor, 3, rep.TopPayload.Label, sc)
		prof.Reasons = append(prof.Reasons, "L7 attack payload detected: "+rep.TopPayload.Label)
	}
	if v2[Dim2xHTTPWAFBypassHdr] >= 0.45 {
		bonus += 0.18
		setRole(RoleWAFExploitActor, 3, TfcExploitBlocked, 0.62+0.25*v2[Dim2xHTTPWAFBypassHdr])
		prof.Reasons = append(prof.Reasons, "WAF header bypass / smuggling anomaly (X-Original-URL / localhost XFF / CL+TE)")
	}
	if v2[Dim2xHTTPWebShellInteract] >= 0.55 {
		prof.ExploitSuccess = true
		bonus += 0.22
		setRole(RoleWebShellImplant, 5, ClassCodeWebShell, 0.88)
		prof.Reasons = append(prof.Reasons, "Encrypted/non-browser dynamic script POST->200 WebShell interaction")
	}

	// 2. HTTP Request / Response / Bidirectional Traffic Verdicts
	if rep.TrafficVerdict.Label == TfcExploitSucceeded && rep.TrafficVerdict.Confidence >= 0.50 {
		prof.ExploitSuccess = true
		bonus += 0.20
		primary := rep.TopPayload.Label
		if !rep.TopPayload.IsAttack || primary == "" {
			primary = TfcExploitSucceeded
		}
		setRole(RoleWAFExploitActor, 4, primary, 0.85+0.12*rep.TrafficVerdict.Confidence)
		prof.Reasons = append(prof.Reasons, "Response confirms exploit success (command echo / secret or SQL stack leak)")
	} else if rep.TrafficVerdict.Label == TfcExploitBlocked && rep.TrafficVerdict.Confidence >= 0.55 {
		primary := rep.TopPayload.Label
		if !rep.TopPayload.IsAttack || primary == "" {
			primary = TfcExploitBlocked
		}
		setRole(RoleWAFExploitActor, 3, primary, 0.72+0.20*rep.TrafficVerdict.Confidence)
		prof.Reasons = append(prof.Reasons, "Inbound exploit payload blocked by server (4xx/WAF response)")
	}
	if ((rep.ResponseVerdict.Label == RespCmdEcho || rep.ResponseVerdict.Label == RespSecretConfigLeak || rep.ResponseVerdict.Label == RespStackTraceLeak) && rep.ResponseVerdict.Confidence >= 0.55) ||
		(rep.TopPayload.IsAttack && (v2[Dim2xHTTPLeakStackSQL] >= 0.55 || v2[Dim2xHTTPLeakSecret] >= 0.55 || v2[Dim2xHTTPEchoCmd] >= 0.55)) {
		prof.ExploitSuccess = true
		bonus += 0.15
	}
	if rep.RequestVerdict.Label == ReqDebugMetadata && rep.RequestVerdict.Confidence >= 0.55 {
		setRole(RoleHighFreqScanner, 2, ReqDebugMetadata, 0.66+0.22*rep.RequestVerdict.Confidence)
		prof.Reasons = append(prof.Reasons, "Sensitive file / debug metadata endpoint probe (.env/.git/actuator)")
	} else if rep.TrafficVerdict.Label == TfcReconScan && rep.TrafficVerdict.Confidence >= 0.55 {
		setRole(RoleHighFreqScanner, 2, TfcReconScan, 0.65+0.22*rep.TrafficVerdict.Confidence)
		prof.Reasons = append(prof.Reasons, "HTTP directory/endpoint reconnaissance sweep (404/403 probe)")
	} else if rep.TrafficVerdict.Label == TfcAIAgentProbe && rep.TrafficVerdict.Confidence >= 0.55 && v2[Dim2xHTTPIsStaticExt] < 0.85 {
		setRole(RoleStealthAIAgent, 3, TfcAIAgentProbe, 0.68+0.22*rep.TrafficVerdict.Confidence)
		prof.Reasons = append(prof.Reasons, "Non-browser AI agent probing metadata/API endpoints")
	}
	if rep.TrafficVerdict.Label == TfcCredentialBrute && rep.TrafficVerdict.Confidence >= 0.55 {
		setRole(RoleBruteForceActor, 3, TfcCredentialBrute, 0.72+0.20*rep.TrafficVerdict.Confidence)
		prof.Reasons = append(prof.Reasons, "Credential brute-force / authentication failure transaction")
	}

	// 3. 256d Transport / TLS / High-Frequency Session NDR Attribution
	if rep.Vec4x != nil {
		v4 := rep.Vec4x
		if v4[Dim4xSessUAJAMismatch] >= 0.50 {
			prof.SpoofedClient = true
			bonus += 0.12
			prof.Reasons = append(prof.Reasons, "Claimed browser User-Agent mismatches headless/scanner TLS JA fingerprint")
		}
		if v4[Dim4xSessParamFuzzRate] >= 0.40 || v4[Dim4xSessErrorStorm] >= 0.35 || v4[Dim4xSessMultiVectorAtk] >= 0.35 {
			prof.HighFrequency = true
		}
		if v4[Dim4xSessParamFuzzRate] >= 0.45 {
			setRole(RoleHighFreqScanner, 4, WireHighFreqFuzzer, 0.78+0.18*v4[Dim4xSessParamFuzzRate])
			prof.Reasons = append(prof.Reasons, "High-frequency parameter mutation fuzzing on target endpoint")
		}
		if v4[Dim4xSessMultiVectorAtk] >= 0.40 {
			bonus += 0.15
			setRole(RoleHighFreqScanner, 4, WireHighFreqFuzzer, 0.80+0.15*v4[Dim4xSessMultiVectorAtk])
			prof.Reasons = append(prof.Reasons, "Single source probing multiple distinct CWE attack families")
		}
		if v4[Dim4xSessErrorStorm] >= 0.40 {
			bonus += 0.12
			setRole(RoleHighFreqScanner, 3, WireReconSweep, 0.74+0.20*v4[Dim4xSessErrorStorm])
			prof.Reasons = append(prof.Reasons, "High-QPS 4xx/5xx error storm (active scanner/fuzzer, not 200-OK SPA traffic)")
		}
		if v4[Dim4xSessAuthFailStreak] >= 0.40 {
			setRole(RoleBruteForceActor, 3, TfcCredentialBrute, 0.75+0.20*v4[Dim4xSessAuthFailStreak])
			prof.Reasons = append(prof.Reasons, "Sustained session consecutive authentication failure streak")
		}
		if v4[Dim4xSessEgressExfil] >= 0.55 {
			prof.ExploitSuccess = true
			setRole(RoleWebShellImplant, 5, WireC2Beacon, 0.82+0.15*v4[Dim4xSessEgressExfil])
			prof.Reasons = append(prof.Reasons, "Sustained high-entropy outbound data exfiltration / implant stream")
		}

		if rep.WireVerdict.IsAttack && rep.WireVerdict.Confidence >= 0.50 {
			wc := rep.WireVerdict.Confidence
			switch rep.WireVerdict.Label {
			case WireHighFreqFuzzer:
				prof.HighFrequency = true
				setRole(RoleHighFreqScanner, 4, WireHighFreqFuzzer, 0.76+0.20*wc)
				prof.Reasons = append(prof.Reasons, "NDR WireClass: High-frequency fuzzer / vulnerability scanner session")
			case WireReconSweep:
				if v4[Dim4xSessQPSLog] >= 0.25 {
					prof.HighFrequency = true
				}
				setRole(RoleHighFreqScanner, 3, WireReconSweep, 0.72+0.20*wc)
				prof.Reasons = append(prof.Reasons, "NDR WireClass: Automated horizontal endpoint reconnaissance sweep")
			case WireC2Beacon:
				setRole(RoleWebShellImplant, 5, WireC2Beacon, 0.82+0.16*wc)
				prof.Reasons = append(prof.Reasons, "NDR WireClass: Periodic jittered C2 beacon / DGA or anomalous TLS heartbeat")
			case WireDNSTunnel:
				setRole(RoleWebShellImplant, 5, WireDNSTunnel, 0.84+0.15*wc)
				prof.Reasons = append(prof.Reasons, "NDR WireClass: High-entropy covert DNS tunnel")
			case WireAIAgentSession:
				setRole(RoleStealthAIAgent, 4, WireAIAgentSession, 0.74+0.20*wc)
				prof.Reasons = append(prof.Reasons, "NDR WireClass: Autonomous LLM/AI agent think-pause & clue-following cadence")
			case WireRawProtoExploit, WireFragmentBypass, WireSlowDoS:
				setRole(RoleRawProtoIntruder, 4, rep.WireVerdict.Label, 0.76+0.20*wc)
				prof.Reasons = append(prof.Reasons, "NDR WireClass: L4 protocol/evasion threat ("+rep.WireVerdict.Label+")")
			}
		}

		// Blend white-box Dim4xAttackerScore when other evidence agrees
		if v4[Dim4xAttackerScore] > maxScore && (maxScore >= 0.45 || v4[Dim4xAttackerScore] >= 0.62) {
			maxScore = 0.5*maxScore + 0.5*v4[Dim4xAttackerScore]
		}
	}

	total := maxScore + bonus
	if total > 0.99 {
		total = 0.99
	}
	prof.Score = total
	prof.IsAttacker = total >= 0.50
	if !prof.IsAttacker {
		prof.Role = RoleBenignClient
		prof.RoleCN = roleLabelCN(RoleBenignClient)
		prof.PrimaryAttack = ""
		prof.SummaryCN = fmt.Sprintf("正常合法客户端（风险评分 %.1f%%）", prof.Score*100)
	} else {
		prof.RoleCN = roleLabelCN(prof.Role)
		pm := LookupClassMeta(prof.PrimaryAttack)
		prof.CWE = pm.CWE
		prof.AttackID = pm.AttackID
		cwePrefix := ""
		if prof.CWE != "" {
			cwePrefix = "[" + prof.CWE + "] "
		}
		atkName := pm.CNName
		if atkName == "" {
			atkName = prof.PrimaryAttack
		}
		suffix := ""
		if prof.ExploitSuccess {
			suffix = "，且响应已确认利用成功闭环"
		}
		if atkName != "" {
			prof.SummaryCN = fmt.Sprintf("%s%.1f%% 风险评分为 %s — 主威胁：%s%s",
				cwePrefix, prof.Score*100, prof.RoleCN, atkName, suffix)
		} else {
			prof.SummaryCN = fmt.Sprintf("%s%.1f%% 风险评分为 %s%s",
				cwePrefix, prof.Score*100, prof.RoleCN, suffix)
		}
	}
	return prof
}
