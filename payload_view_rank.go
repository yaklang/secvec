package secvec

import (
	"errors"
	"math"
	"slices"

	"github.com/yaklang/minirehs/ragel"
)

// Each forest sees the segment's original lexical evidence, the current
// interpretation and the raw interpretation, in that order. Subsets of
// the same layout allow feature ablations without changing the scanner.
const viewRankWidth = 88 + 2*len(InterpretationVector{})

// PayloadViewRankModel is an immutable binary ensemble for whole values.
// Train it separately with train_view_rank.py. No model is loaded by default.
type PayloadViewRankModel struct {
	forests []*rankForest
	grid    bool
}

// DecodePayloadViewRankModel checks an SVVRNK01 envelope with 1, 3 or 5
// length-prefixed SVVROL01 wide forests. Checksums detect corruption.
// Only load models from a trusted source.
func DecodePayloadViewRankModel(data []byte) (*PayloadViewRankModel, error) {
	b, n := rankHeader(data, "SVVRNK01")
	invalid := errors.New("secvec: invalid whole-value ranking model")
	if n == 0 {
		return nil, invalid
	}
	m := &PayloadViewRankModel{forests: make([]*rankForest, n)}
	for i := range m.forests {
		f := b.next("SVVROL01", viewRankWidth)
		if f == nil {
			return nil, invalid
		}
		m.grid = m.grid || usesGrid(f, 88) || usesGrid(f, 88+len(InterpretationVector{}))
		m.forests[i] = compileRankForest(f)
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return m, nil
}

// PayloadViewRanking describes the auxiliary evidence only. Candidates,
// Terminal and Limited use one bit per FieldEncoding. Limited also has
// bit zero set if the raw syntax was truncated. A candidate represents
// a hypothesis about an entire value, never a substring or document part.
//
// Support is the largest median distance to a weak cut across candidates.
// Confirmation is the smallest median distance to a strict cut across
// terminal readings. The first preserves any supporting interpretation.
// The second requires agreement across competing final interpretations.
// Neither quantity is a probability. Check Available before reading them.
type PayloadViewRanking struct {
	NativeRisk      float64             `json:"native_risk"`
	Candidates      ragel.FieldSet      `json:"candidates"`
	Terminal        ragel.FieldSet      `json:"terminal"`
	Limited         ragel.FieldSet      `json:"limited"`
	Available       bool                `json:"available"`
	CarrierDominant bool                `json:"carrier_dominant"`
	Strongest       ragel.FieldEncoding `json:"strongest"`
	WeakestTerminal ragel.FieldEncoding `json:"weakest_terminal"`
	Support         float64             `json:"support"`
	Confirmation    float64             `json:"confirmation"`
}

func (m *PayloadViewRankModel) margins(x *[viewRankWidth]float32) (support, confirm float64) {
	var low, high [maxRankReplicas]float64
	var k rankKeys
	k.encode(x[:])
	n := len(m.forests)
	for j, f := range m.forests {
		margin := f.score(x[:], &k)
		low[j], high[j] = margin-f.weak, margin-f.high
	}
	slices.Sort(low[:n])
	slices.Sort(high[:n])
	return low[n/2], high[n/2]
}

func (m *PayloadViewRankModel) observe(wire *PVec2x, views *payloadReadings, q *PayloadViewRanking) {
	views.projectViewInputs(wire, m, q, nil)
}

// Projection and inference use the same candidate selection, order,
// identity suffix and wire prefix. Do not let a callback retain mutable
// storage shared by two successive candidates.
func (views *payloadReadings) projectViewInputs(wire *PVec2x, m *PayloadViewRankModel, q *PayloadViewRanking, visit func(ragel.FieldEncoding, PayloadViewVector)) {
	q.Candidates, q.Terminal, q.Limited = views.selectViews()
	if q.Limited != 0 || q.Terminal == 0 {
		return
	}
	var x [viewRankWidth]float32
	copy(x[:88], wire[:88])
	const rawStart = 88 + len(InterpretationVector{})
	(*InterpretationVector)(x[rawStart:]).project(&views[0])
	for mode := ragel.FieldPercent; mode <= ragel.FieldHTMLReferences; mode++ {
		if q.Candidates&(1<<mode) == 0 {
			continue
		}
		clear(x[88:rawStart])
		(*InterpretationVector)(x[88:rawStart]).project(&views[mode])
		if visit != nil {
			visit(mode, PayloadViewVector(x))
			continue
		}
		lo, hi := m.margins(&x)
		if q.Strongest == 0 || lo > q.Support {
			q.Strongest, q.Support = mode, lo
		}
		if q.Terminal&(1<<mode) != 0 && (q.WeakestTerminal == 0 || hi < q.Confirmation) {
			q.WeakestTerminal, q.Confirmation = mode, hi
		}
	}
	q.Available = true
}

// Test dependence on the encoding cue alone. A derived multi-primitive
// confirmation or short probe can inherit that same activation. Neither
// supplies an independent semantic primitive. Leave every tied primitive,
// localized match and non-classifier decision on its native side.
func carrierDominant(v PVec2x, r *PayloadDetection) bool {
	if !r.Alert || r.Source != PayloadFromModel || r.Evidence.Localized || r.Evidence.InCodeFence {
		return false
	}
	pack := v[Dim2xEvasionPackerObfusc]
	v[Dim2xEvasionPackerObfusc] = 0
	return pack > maxPayloadAttackPrim(&v)
}

func (q *PayloadViewRanking) combine(out *DetectionResult, r *PayloadDetection, wire PVec2x) {
	q.NativeRisk = out.RiskScore
	out.RiskSource = PayloadViewRisk
	below := math.Nextafter(.5, 0)
	if out.Alert {
		out.RiskScore = .5 + .5*q.NativeRisk
	} else {
		out.RiskScore = min(.5*q.NativeRisk, below)
	}
	if q.Limited != 0 {
		out.Uncertainty |= LimitedSyntax
	}
	if !q.Available || out.Review || r.Prediction.IsOOD || r.Prediction.AllowlistVetoed {
		return
	}
	out.Uncertainty |= AmbiguousContext
	if out.Alert {
		q.CarrierDominant = carrierDominant(wire, r)
		if q.CarrierDominant && q.Support < 0 {
			out.RiskScore = min(sigmoid64(q.Support), below)
		}
		return
	}
	// A margin just below zero can otherwise round to 0.5.
	score := sigmoid64(q.Confirmation)
	if q.Confirmation < 0 {
		score = min(score, below)
	}
	out.RiskScore = max(out.RiskScore, score)
	if score >= .5 && out.Family == "" {
		out.Uncertainty |= UnknownFamily
	}
}

// DetectPayloadViewResult returns the native decision and an optional
// whole-value ranking in a single segmented scan. The model requires
// 128d lexical input. An empty or incomplete document has no score.
// Multiple segments, absent interpretations and limited coverage retain
// the native side of 0.5. The native family and evidence remain unchanged.
// An additional policy alert is evidence about the whole segment, without
// a classifier family or a localized chain unless already reported.
//
// Use DetectionPolicy{Source: PayloadViewRisk, AlertAt: 0.5} to measure
// the support and agreement operating point. Zero policy preserves native
// decisions. Thresholds for a different model require separate calibration.
func (m *Model) DetectPayloadViewResult(raw []byte, ranker *PayloadViewRankModel) (DetectionResult, PayloadViewRanking, error) {
	var out DetectionResult
	var q PayloadViewRanking
	out.Coverage.InputBytes = len(raw)
	if m == nil || m.effectiveDim() != DimPVec2x || ranker == nil || len(ranker.forests) == 0 {
		out.Review = true
		out.summarize()
		return out, q, errors.New("secvec: whole-value ranking requires a 128d payload model and a view ranker")
	}
	data := wholePayloadRank{view: ranker}
	r, err := m.detectPayload(raw, ContentOff, nil, nil, &payloadStructureObserver{
		options: rankInterpretationOptions(ranker.grid),
		whole:   &data,
	})
	var syntax *DetectionSyntax
	if r.Segments == 1 {
		syntax = &data.syntax
	}
	out.setPayload(r, err, syntax)
	if out.Coverage.Complete {
		if r.Segments == 1 {
			q = data.viewRank
		}
		q.combine(&out, &r, data.wire)
	}
	out.summarize()
	return out, q, err
}

// PayloadViewVector stores the first 88 wire features followed by the
// candidate and identity interpretation vectors, in that order.
type PayloadViewVector [viewRankWidth]float32

// UsesGrid reports whether ranking needs grid coordinates.
func (m *PayloadViewRankModel) UsesGrid() bool { return m != nil && m.grid }

// Margins returns median support and confirmation margins for one input.
// They are signed differences from model thresholds, not probabilities.
func (m *PayloadViewRankModel) Margins(x *PayloadViewVector) (support, confirmation float64, ok bool) {
	if m == nil || len(m.forests) == 0 || x == nil {
		return 0, 0, false
	}
	support, confirmation = m.margins((*[viewRankWidth]float32)(x))
	return support, confirmation, true
}

// RankViews ranks a finished field using the supplied wire projection and
// borrowed syntax views. Incomplete inputs remain visible through Limited.
// The method never retains the views or issues another scan.
func (m *PayloadViewRankModel) RankViews(wire *PVec2x, readings *PayloadReadings) (q PayloadViewRanking, err error) {
	if m == nil || len(m.forests) == 0 || wire == nil || readings == nil {
		return q, errors.New("secvec: missing view model or projections")
	}
	m.observe(wire, (*payloadReadings)(readings), &q)
	return q, nil
}

// Apply evaluates view risk on a copy of the native result. Callers must
// supply the original detection and wire vector for the same payload.
func (q PayloadViewRanking) Apply(out DetectionResult, native PayloadDetection, wire PVec2x) (DetectionResult, PayloadViewRanking) {
	q.combine(&out, &native, wire)
	return out, q
}
