package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// PayloadResultOptions enables one optional projection of each disjoint
// segment. A ranker uses the exact syntax configuration of its training
// export. Leave Syntax zero when providing a ranker.
type PayloadResultOptions struct {
	Syntax ragel.SyntaxOptions
	Ranker *PayloadRankModel
}

// DetectPayloadResult returns a detached decision and a named risk score.
// Without a ranker the score is DetectPayload's final evidence strength,
// zero on native passes. With one, the supplied ranker orders the original
// winning segment. The original family, alert and review never change.
// Only the potential document winners are retained during the single pass.
func (m *Model) DetectPayloadResult(raw []byte, options PayloadResultOptions) (DetectionResult, error) {
	return m.detectPayloadResult(raw, options, nil)
}

// DetectPayloadResultWithCandidates attaches available family diagnostics
// from the same scan. No additional classifier or syntax pass is run.
func (m *Model) DetectPayloadResultWithCandidates(raw []byte, options PayloadResultOptions) (CandidateResult, error) {
	var trace familyTrace
	r, err := m.detectPayloadResult(raw, options, &trace)
	if err != nil {
		return CandidateResult{DetectionResult: r}, err
	}
	return trace.result(r), nil
}

func (m *Model) detectPayloadResult(raw []byte, options PayloadResultOptions, trace *familyTrace) (DetectionResult, error) {
	return m.detectPayloadResultObservedWithVecUsing(raw, options, trace, nil, nil)
}

func (m *Model) detectPayloadResultUsing(raw []byte, options PayloadResultOptions, session *FieldSession) (DetectionResult, error) {
	return m.detectPayloadResultObservedWithVecUsing(raw, options, nil, session, nil)
}

func (m *Model) detectPayloadResultWithVecUsing(raw []byte, options PayloadResultOptions, session *FieldSession, vecOut *PVec2x) (DetectionResult, error) {
	return m.detectPayloadResultObservedWithVecUsing(raw, options, nil, session, vecOut)
}

func (m *Model) detectPayloadResultObservedWithVecUsing(raw []byte, options PayloadResultOptions, trace *familyTrace, session *FieldSession, vecOut *PVec2x) (DetectionResult, error) {
	if vecOut != nil {
		*vecOut = PVec2x{}
	}
	var out DetectionResult
	out.Coverage.InputBytes = len(raw)
	var candidates PayloadRankSelection
	var observer *payloadStructureObserver
	opts := options.Syntax
	if options.Ranker != nil {
		if len(options.Ranker.forests) == 0 || opts != (ragel.SyntaxOptions{}) {
			out.Review = true
			out.summarize()
			return out, errors.New("secvec: payload ranking needs an initialized model and its fixed syntax options")
		}
		opts = options.Ranker.SyntaxOptions()
	}
	if opts != (ragel.SyntaxOptions{}) {
		if opts.Languages == 0 {
			out.Review = true
			out.summarize()
			return out, errors.New("secvec: specify syntax languages for payload observations")
		}
		observer = &payloadStructureObserver{options: opts, rank: &candidates}
	}
	r, err := m.detectPayloadObservedWithVec(raw, ContentOff, nil, nil, observer, session, trace, vecOut)
	var syntax *DetectionSyntax
	if observer != nil {
		if q := candidates.winner(r.Evidence.Index); q != nil {
			syntax = &q.syntax
		}
	}
	out.setPayload(r, err, syntax)
	if err != nil || !out.Coverage.Complete {
		out.summarize()
		return out, err
	}
	a := r.Evidence
	if candidates.limited != 0 {
		out.Uncertainty |= LimitedSyntax
	}
	if options.Ranker != nil {
		rank, e := candidates.Score(a.Index, options.Ranker)
		if e != nil {
			out.RiskSource, out.RiskScore = "", 0
			out.summarize()
			return out, e
		}
		out.RiskSource, out.RiskScore = PayloadRankingRisk, rank.Score
	}
	out.summarize()
	return out, nil
}

func (out *DetectionResult) setPayload(r PayloadDetection, err error, syntax *DetectionSyntax) {
	out.Alert, out.Review = r.Alert, r.Review || err != nil
	out.SerializedContent = r.SerializedContent
	if r.ContextRequired {
		out.Uncertainty |= RequiresFieldContext
		if r.ConfusableName {
			out.Uncertainty |= ConfusableFieldName
		}
	}
	out.Coverage.PayloadBytes, out.Coverage.Segments = r.ScannedBytes, r.Segments
	n := out.Coverage.InputBytes
	out.Coverage.Complete = err == nil && !r.Incomplete && n > 0 && r.ScannedBytes == n
	if !out.Coverage.Complete {
		return
	}
	if r.Source != PayloadFromStructure {
		out.RiskSource, out.RiskScore = PayloadEvidenceRisk, float64(r.Risk)
	}
	out.Family, out.Attribution = r.Family, string(r.Source)
	a := r.Evidence
	out.Evidence = DetectionEvidence{Start: a.ByteStart, End: a.ByteEnd, Localized: a.Localized, Decoded: a.Decoded, Chain: a.DominantChain, Segment: a.Index}
	// Copy optional observations together. Neither pointer may keep the
	// worker's candidates alive or borrow storage from a later request.
	c := ClassConfidence{Label: r.Prediction.Label, Score: r.Prediction.Confidence}
	if syntax != nil {
		extra := &struct {
			syntax     DetectionSyntax
			confidence ClassConfidence
		}{*syntax, c}
		out.Syntax = &extra.syntax
		if c.Label != "" {
			out.Confidence = &extra.confidence
		}
	} else if c.Label != "" {
		confidence := c
		out.Confidence = &confidence
	}
}
