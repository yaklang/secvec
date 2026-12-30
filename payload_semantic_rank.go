package secvec

import (
	"errors"
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// PayloadSemanticRanking describes an optional comparison against native
// evidence. Candidates, Terminal and Limited use one bit per FieldEncoding.
// The raw interpretation participates alone when Candidates is zero.
// Support is the largest distance to the support cut. Confirmation is
// the smallest distance to the recovery cut. They can come from different
// terminal views. For raw inputs Expression measures similarity to benign
// rule syntax relative to the auxiliary contrast cut. AllStructured
// requires a recognized language and word separation in every terminal
// view. None of these scores is a probability.
type PayloadSemanticRanking struct {
	NativeRisk      float64             `json:"native_risk"`
	Candidates      ragel.FieldSet      `json:"candidates"`
	Terminal        ragel.FieldSet      `json:"terminal"`
	Limited         ragel.FieldSet      `json:"limited"`
	Available       bool                `json:"available"`
	AllStructured   bool                `json:"all_structured"`
	CarrierDominant bool                `json:"carrier_dominant"`
	Strongest       ragel.FieldEncoding `json:"strongest"`
	Weakest         ragel.FieldEncoding `json:"weakest"`
	Support         float64             `json:"support"`
	Confirmation    float64             `json:"confirmation"`
	Expression      float64             `json:"expression"`
}

func (m *PayloadSemanticRankModel) observe(views *payloadReadings, q *PayloadSemanticRanking) {
	q.Candidates, q.Terminal, q.Limited = views.selectViews()
	if q.Limited != 0 {
		return
	}
	if q.Candidates == 0 {
		x := semanticInput{view: &views[0]}
		x.eager()
		s, _ := m.semantics(&x)
		q.Support, q.Confirmation = s-m.rawSupport, s-m.rawConfirmation
		q.Expression = m.expressionMargin(&x)
		q.Available = true
		return
	}
	// Only complete terminal hypotheses vote. Intermediate views must
	// still have complete coverage. Never use parts of one interpretation
	// to fill in the missing evidence of another.
	q.AllStructured = q.Terminal != 0
	for mode := ragel.FieldPercent; mode <= ragel.FieldHTMLReferences; mode++ {
		if q.Terminal&(1<<mode) == 0 {
			continue
		}
		v := &views[mode]
		x := semanticInput{view: v}
		x.eager()
		structure, first := m.semantics(&x)
		lo := m.support(&x, v.Grams, first) - m.viewSupport
		hi := structure - m.viewConfirmation
		if !q.Available || lo > q.Support {
			q.Strongest, q.Support = mode, lo
		}
		if !q.Available || hi < q.Confirmation {
			q.Weakest, q.Confirmation = mode, hi
		}
		// Preserve compact expressions that lack independent text context.
		q.AllStructured = q.AllStructured && v.Summary.Languages&ragel.SyntaxAll != 0 &&
			m.terminal.separated(&x, v.Profile)
		q.Available = true
	}
}

// Resolve saturation inside each policy band. Independent readings get
// one percent of the within-band score, with missing coverage at neutral.
// The explicit clamp also covers a sum rounding up from below one.
func (m *PayloadSemanticRankModel) order(score float64, q *PayloadSemanticRanking) float64 {
	agreement := .5
	if q.Available {
		if q.Terminal == 0 {
			agreement = sigmoid64(q.Confirmation + m.rawConfirmation)
		} else {
			a := sigmoid64(q.Confirmation + m.viewConfirmation)
			b := sigmoid64(q.Support + m.viewSupport)
			agreement = (a + b) / 2
		}
	}
	if score >= .5 {
		return .5 + .99*(score-.5) + .005*agreement
	}
	return min(.99*score+.005*agreement, math.Nextafter(.5, 0))
}

func (q *PayloadSemanticRanking) combine(out *DetectionResult, r *PayloadDetection, wire PVec2x) {
	q.NativeRisk = out.RiskScore
	out.RiskSource = PayloadSemanticRisk
	below := math.Nextafter(.5, 0)
	out.RiskScore = min(.5*q.NativeRisk, below)
	if out.Alert {
		out.RiskScore = .5 + .5*q.NativeRisk
	}
	if q.Limited != 0 {
		out.Uncertainty |= LimitedSyntax
	}
	if !q.Available || out.Review || r.Prediction.IsOOD || r.Prediction.AllowlistVetoed ||
		r.Evidence.Localized || r.Evidence.InCodeFence || (r.Source != PayloadFromModel && r.Source != PayloadFromContext) {
		return
	}
	pack := wire[Dim2xEvasionPackerObfusc]
	wire[Dim2xEvasionPackerObfusc] = 0
	peak := maxPayloadAttackPrim(&wire)
	q.CarrierDominant = pack > peak
	decoded := q.Terminal != 0
	if decoded {
		out.Uncertainty |= AmbiguousContext
	}
	if !out.Alert {
		// Recovery on raw text needs a separate lexical cue.
		if decoded || peak > 0 {
			score := sigmoid64(q.Confirmation)
			if q.Confirmation < 0 {
				score = min(score, below)
			}
			out.RiskScore = max(out.RiskScore, score)
			if score >= .5 && out.Family == "" {
				out.Uncertainty |= UnknownFamily
			}
		}
		return
	}
	if decoded {
		// Do not discount short opaque readings just because decoding
		// succeeded. Preserve strong independent lexical evidence.
		if peak < .8 && (q.AllStructured || q.CarrierDominant) && q.Support < 0 {
			out.RiskScore = min(sigmoid64(q.Support), below)
		}
		return
	}
	// Benign expression syntax alone never outweighs a primitive or
	// a confirming structure model. The second route requires low
	// structure support and a non-saturated original classifier.
	if peak == 0 && q.Confirmation < 0 {
		margin := q.Confirmation
		if r.Prediction.AttackProb < .99 && q.Support < 0 {
			margin = q.Support
		} else if q.Expression >= 0 {
			margin = max(margin, -q.Expression)
		} else {
			return
		}
		out.RiskScore = min(sigmoid64(margin), below)
	}
}

// DetectPayloadSemanticResult returns the original decision and an
// experimental rank from a single scan. It requires a separate SVSEMR01
// model and 128d lexical observations. No ranker is enabled by default.
// Use DetectionPolicy{Source: PayloadSemanticRisk, AlertAt: 0.5} for the
// support and confirmation operating point. A policy-only hit applies to
// the whole segment and adds no family or localized evidence. The zero
// policy always retains the native decision. A partial or multi-segment
// interpretation cannot move the native decision across the midpoint.
func (m *Model) DetectPayloadSemanticResult(raw []byte, ranker *PayloadSemanticRankModel) (DetectionResult, PayloadSemanticRanking, error) {
	return m.payloadSemanticResult(raw, ranker, nil)
}

func (m *Model) payloadSemanticResult(raw []byte, ranker *PayloadSemanticRankModel, worker *PayloadWorker) (DetectionResult, PayloadSemanticRanking, error) {
	var out DetectionResult
	var q PayloadSemanticRanking
	out.Coverage.InputBytes = len(raw)
	if m == nil || m.effectiveDim() != DimPVec2x || ranker == nil || ranker.joint == nil {
		out.Review = true
		out.summarize()
		return out, q, errors.New("secvec: semantic ranking requires a 128d payload model and a semantic ranker")
	}
	var data *wholePayloadRank
	var obs *payloadStructureObserver
	var session *FieldSession
	if worker != nil {
		if worker.semanticRank == nil {
			worker.semanticRank = new(wholePayloadRank)
		}
		data = worker.semanticRank
		*data = wholePayloadRank{semantic: ranker}
		obs = &worker.semanticObs
		session = &worker.session
	} else {
		data = new(wholePayloadRank)
		data.semantic = ranker
		obs = new(payloadStructureObserver)
	}
	o := rankInterpretationOptions(ranker.grid)
	ranker.plan.observers(&o)
	o.FieldGrams = true
	*obs = payloadStructureObserver{options: o, whole: data}
	r, err := m.detectPayloadUsing(raw, ContentOff, nil, nil, obs, session)
	*obs = payloadStructureObserver{}
	if data.missingGrams && err == nil {
		err = errors.New("secvec: missing field gram observation")
	}
	var syntax *DetectionSyntax
	if r.Segments == 1 {
		syntax = &data.syntax
	}
	out.setPayload(r, err, syntax)
	if out.Coverage.Complete {
		if r.Segments == 1 {
			q = data.semanticRank
		}
		q.combine(&out, &r, data.wire)
		out.RiskScore = ranker.order(out.RiskScore, &q)
	}
	out.summarize()
	return out, q, err
}
