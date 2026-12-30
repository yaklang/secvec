package secvec

import "math"

// CandidateResult is the opt-in companion to DetectionResult. Candidates
// are the labels of a compatible local witness, including its winner.
// PayloadModel is an independent ranking of a whole-payload classifier.
// Signals are primitive activations and Witnesses are other field-local
// findings. All diagnostics are optional and absent on passes, errors and
// incomplete captures. None influences the decision or Recommend.
type CandidateResult struct {
	DetectionResult
	PayloadModel *PayloadRanking   `json:"payload_model,omitempty"`
	Candidates   []FamilyCandidate `json:"candidates,omitempty"`
	Signals      []FamilySignal    `json:"family_signals,omitempty"`
	Witnesses    []FamilyWitness   `json:"other_witnesses,omitempty"`
}

// PayloadRanking reports a complete single-segment model before policy or
// semantic recovery. Winner can be benign. Candidates include only attack
// rows. No ranking is synthesized for cached verdicts or pruned tails.
type PayloadRanking struct {
	Winner     string            `json:"winner"`
	Score      float32           `json:"score"`
	Candidates []FamilyCandidate `json:"candidates"`
}

// FamilyCandidate is one of at most three distinct attack families,
// ordered by score within a single head. ModelRank is one-based among
// ALL rows including benign and other. Score is the original head's
// value (fused score for payload, full softmax for morpheme). It is
// uncalibrated and is comparable only within that head. The span in
// DetectionResult belongs to the selected family only. In particular a
// runner-up is not evidence of a second attack.
type FamilyCandidate struct {
	Family    string  `json:"family"`
	Source    string  `json:"source"`
	Score     float32 `json:"score"`
	ModelRank int     `json:"model_rank"`
}

// FamilySignal records an existing positive feature coordinate. The
// strongest coordinate per family retains its own input location. A
// field index of -1 denotes a whole single-segment payload. There is
// no implied common span or joint likelihood across fields or families.
type FamilySignal struct {
	Family     string        `json:"family"`
	Dimension  int           `json:"dimension"`
	Strength   float32       `json:"strength"`
	FieldIndex int           `json:"field_index"`
	Location   ParamLocation `json:"location,omitempty"`
}

// FamilyWitness identifies an independently scored local structure
// outside the primary family. Its score is local to its own model head.
// The wire interval is half-open. Both offsets are zero when it cannot
// be inverted exactly. Witnesses do not confer blocking authority.
type FamilyWitness struct {
	FamilyCandidate
	FieldIndex int           `json:"field_index"`
	Location   ParamLocation `json:"location"`
	Start      int           `json:"start"`
	End        int           `json:"end"`
	Decoded    bool          `json:"decoded"`
}

const familyLimit = 3

type familyHead struct {
	index, n  int
	loc       ParamLocation
	recovered bool
	items     [familyLimit]FamilyCandidate
}

// The caller supplies a trace only for an explicit request. Scoring a
// rejected hypothesis cannot overwrite the selected field's ranking.
type familyTrace struct {
	pending     familyHead
	payload     familyHead
	winner      string
	winnerScore float32
	heads       []familyHead
	signals     [familyLimit]FamilySignal
	n           int
}

func (t *familyTrace) observePayload(classes []ClassEntry, scores []float64) {
	var top [familyLimit]int
	n, best := 0, 0
	for i := range classes {
		if scores[i] > scores[best] {
			best = i
		}
		if classes[i].Meta.IsAttack {
			n = insertRank(&top, n, i, scores)
		}
	}
	t.winner, t.winnerScore = classes[best].Meta.Name, float32(scores[best])
	t.payload.n = n
	for k, i := range top[:n] {
		t.payload.items[k] = FamilyCandidate{Family: classes[i].Meta.Name, Source: "payload.fused", Score: float32(scores[i]), ModelRank: fullRank(i, scores)}
	}
}

// Compare in the source precision. Ties preserve class declaration order.
func insertRank(top *[familyLimit]int, n, i int, scores []float64) int {
	j := n
	for j > 0 && scores[i] > scores[top[j-1]] {
		j--
	}
	if j == familyLimit {
		return n
	}
	n = min(familyLimit, n+1)
	copy(top[j+1:n], top[j:n-1])
	top[j] = i
	return n
}

func fullRank(i int, scores []float64) int {
	rank := 1
	for j, v := range scores {
		if v > scores[i] || v == scores[i] && j < i {
			rank++
		}
	}
	return rank
}

func (t *familyTrace) observe(source string, matrix []islandWeightRow, logits []float64, best int, denominator float64) {
	t.rankLabels(source, logits, best, denominator, familyLabels{rows: matrix})
}

func (t *familyTrace) observeLabels(source string, labels []string, logits []float64, best int, denominator float64) {
	t.rankLabels(source, logits, best, denominator, familyLabels{names: labels})
}

type familyLabels struct {
	rows  []islandWeightRow
	names []string
}

func (m familyLabels) at(i int) string {
	if m.rows != nil {
		return m.rows[i].Label
	}
	return m.names[i]
}

func (t *familyTrace) rankLabels(source string, logits []float64, best int, denominator float64, labels familyLabels) {
	t.pending = familyHead{}
	if source == "" || labels.at(best) == "other" || labels.at(best) == "benign" {
		return
	}
	// Compare the original float64 logits, retaining declaration order
	// on ties. Do not renormalize after dropping non-family labels.
	var top [familyLimit]int
	n := 0
	for i := range logits {
		name := labels.at(i)
		if name == "other" || name == "benign" {
			continue
		}
		n = insertRank(&top, n, i, logits)
	}
	t.pending.n = n
	for k, i := range top[:n] {
		rank := fullRank(i, logits)
		t.pending.items[k] = FamilyCandidate{Family: labels.at(i), Source: source, Score: float32(math.Exp(logits[i]-logits[best]) / denominator), ModelRank: rank}
	}
}

func (t *familyTrace) accept(index int, loc ParamLocation, d islandDecision) {
	if t == nil {
		return
	}
	h := t.pending
	t.pending = familyHead{}
	if h.n == 0 || d.family != h.items[0].Family || d.strength != h.items[0].Score {
		return
	}
	h.index, h.loc, h.recovered = index, loc, d.recover
	// The payload pass accepts at most one head and never appends a
	// second field. Keep that value inline until the result is detached.
	if index < 0 {
		t.pending = h
		return
	}
	t.heads = append(t.heads, h)
}

func (t *familyTrace) result(out DetectionResult) CandidateResult {
	r := CandidateResult{DetectionResult: out}
	if !out.Alert || !out.Coverage.Complete {
		return r
	}
	index := -1
	if f := out.Evidence.Field; f != nil {
		index = f.Index
	}
	heads := t.heads
	if index < 0 && t.pending.index < 0 {
		heads = []familyHead{t.pending}
	}
	for _, h := range heads {
		if h.index == index && h.items[0].Family == out.Family {
			r.Candidates = append([]FamilyCandidate(nil), h.items[:h.n]...)
			break
		}
	}
	if t.payload.n > 0 {
		// The slice and its owning header share one detached allocation.
		h := new(struct {
			PayloadRanking
			items [familyLimit]FamilyCandidate
		})
		h.Winner, h.Score = t.winner, t.winnerScore
		h.items = t.payload.items
		h.Candidates = h.items[:t.payload.n:t.payload.n]
		r.PayloadModel = &h.PayloadRanking
	}
	if t.n > 0 {
		r.Signals = append([]FamilySignal(nil), t.signals[:t.n]...)
	}
	return r
}

func (t *familyTrace) observeSignals(v *PVec2x, index int, loc ParamLocation) {
	for _, p := range [...]struct {
		dim    int
		family string
	}{
		{DimPrimSQLDML, ClassSQLi}, {DimPrimSQLFunc, ClassSQLi}, {DimPrimTautology, ClassSQLi},
		{DimPrimXSSTagDOM, ClassXSS}, {DimPrimXSSEventProto, ClassXSS},
		{DimPrimCmdShellMeta, ClassCMDi}, {DimPrimCmdBinOS, ClassCMDi},
		{DimPrimPathTraversal, ClassPathTraversal}, {DimPrimSSRFNetScheme, ClassSSRF},
		{DimPrimTemplateExpr, ClassSSTI}, {DimPrimDeserMagic, ClassDeserialization},
		{DimPrimXXEEntity, ClassXXE}, {DimPrimNoSQLLDAP, ClassNoSQLiLDAPi},
		{DimPrimWebShellCode, ClassCodeWebShell}, {DimPrimPromptInj, ClassPromptInjection},
		{Dim2xSubSQLiUnionStack, ClassSQLi}, {Dim2xSubSQLiTimeError, ClassSQLi},
		{Dim2xSubXSSBreakout, ClassXSS}, {Dim2xSubXSSDOMSink, ClassXSS},
		{Dim2xSubDeserJavaJSON, ClassDeserialization}, {Dim2xSubDeserPHPPy, ClassDeserialization},
		{Dim2xSubCMDiUnix, ClassCMDi}, {Dim2xSubCMDiWinPS, ClassCMDi},
		{Dim2xSubJNDILookup, ClassJNDI}, {Dim2xSubSSTIEngine, ClassSSTI},
		{Dim2xSubCRLFHeaderSplit, ClassCRLF},
	} {
		if strength := v[p.dim]; strength > 0 {
			t.signal(FamilySignal{Family: p.family, Dimension: p.dim, Strength: strength, FieldIndex: index, Location: loc})
		}
	}
}

func (t *familyTrace) signal(s FamilySignal) {
	j := t.n
	for i, v := range t.signals[:t.n] {
		if v.Family == s.Family {
			if v.Strength >= s.Strength {
				return
			}
			j = i
			break
		}
	}
	if j == t.n && t.n < familyLimit {
		t.n++
	}
	for j > 0 && t.signals[j-1].Strength < s.Strength {
		if j < familyLimit {
			t.signals[j] = t.signals[j-1]
		}
		j--
	}
	if j < familyLimit {
		t.signals[j] = s
	}
}

func headSource(rows []islandWeightRow) string {
	switch &rows[0] {
	case &islandWeights[0]:
		return "morpheme.island"
	case &jointIslandWeights[0]:
		return "morpheme.attribute"
	case &relationIslandWeights[0]:
		return "morpheme.relation"
	case &guardWeights[0]:
		return "morpheme.guard"
	case &interpolationWeights[0]:
		return "morpheme.interpolation"
	case &dispatchWeights[0]:
		return "morpheme.dispatch"
	default:
		return ""
	}
}

// FamilyRanking replays detached scores and field evidence for an offline
// comparison. The zero value starts a new request. It does not run a model,
// change a verdict or rescale independent heads into a common probability.
// Do not copy it after use or share it between concurrent requests.
type FamilyRanking struct {
	trace familyTrace
}

// ObserveIsland records one hypothesis in model order. winner and denominator
// belong to the complete original head (including non-family labels).
// Invalid inputs discard the pending hypothesis but not prior attachments.
func (r *FamilyRanking) ObserveIsland(source string, labels []string, logits []float64, winner int, denominator float64) bool {
	r.trace.pending = familyHead{}
	if len(labels) != len(logits) || winner < 0 || winner >= len(labels) || denominator <= 0 || math.IsInf(denominator, 0) || math.IsNaN(denominator) {
		return false
	}
	for i, x := range logits {
		if labels[i] == "" || math.IsInf(x, 0) || math.IsNaN(x) {
			return false
		}
	}
	r.trace.observeLabels(source, labels, logits, winner, denominator)
	return true
}

// Attach retains the observed ranking only when the accepted assessment
// has the same winner and score. A negative index denotes the payload.
func (r *FamilyRanking) Attach(index int, loc ParamLocation, result IslandAssessment) {
	if !result.Available {
		r.trace.pending = familyHead{}
		return
	}
	r.trace.accept(index, loc, islandDecision{family: result.Family, strength: result.Score, recover: result.Recovered})
}

// Pending reports the number of current candidates before field attachment.
// A payload head stays inline and remains pending for For.
func (r *FamilyRanking) Pending() int { return r.trace.pending.n }

// FieldCount excludes the separate whole-payload result.
func (r *FamilyRanking) FieldCount() int { return len(r.trace.heads) }

// ObservePayload takes the complete fused class output, in declaration order.
// A failed update drops the previous payload ranking to avoid stale evidence.
func (r *FamilyRanking) ObservePayload(classes []ClassEntry, scores []float64) bool {
	r.trace.payload = familyHead{}
	r.trace.winner, r.trace.winnerScore = "", 0
	if len(classes) == 0 || len(classes) != len(scores) {
		return false
	}
	for i, x := range scores {
		if classes[i].Meta.Name == "" || math.IsInf(x, 0) || math.IsNaN(x) || math.Abs(x) > math.MaxFloat32 {
			return false
		}
	}
	r.trace.observePayload(classes, scores)
	return true
}

// AddSignal retains the strongest independent evidence for each family.
func (r *FamilyRanking) AddSignal(s FamilySignal) {
	if s.Family != "" && !math.IsNaN(float64(s.Strength)) && !math.IsInf(float64(s.Strength), 0) {
		r.trace.signal(s)
	}
}

// Signals returns a detached, strength-ordered copy of the retained signals.
func (r *FamilyRanking) Signals() []FamilySignal {
	return append([]FamilySignal(nil), r.trace.signals[:r.trace.n]...)
}

// For applies the same coverage, field and winner checks as live reporting.
// The supplied decision is preserved.
func (r *FamilyRanking) For(d DetectionResult) CandidateResult { return r.trace.result(d) }
