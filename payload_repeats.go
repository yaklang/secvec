package secvec

import (
	"github.com/yaklang/secvec/vecplan"
	"slices"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func (d *payloadDocument) observe(s *payloadStream, result *PayloadDetection) {
	if d.segments == 0 && len(s.raw) >= 16 && browserRegionPrefix(s.raw) {
		d.markupFrom, d.markupEnd = activeMarkupRegion(s.raw)
	}
	confirmed := s.documentWitness(result)
	d.add(s, result, confirmed)
	// The raw HTML reader has already excluded comments, examples and
	// inert elements, even when those span more than one model segment.
	if d.markupEnd != 0 && d.markupFrom >= s.sum.span.Start && d.markupFrom < s.sum.span.End &&
		!result.Prediction.AllowlistVetoed && !s.sum.benignSerialized {
		matched := *result
		matched.markupRegionMatch(d.markupFrom, d.markupEnd)
		for _, slot := range [...]*payloadCandidate{&d.plain, &d.source} {
			if !slot.result.Alert {
				*slot = payloadCandidate{result: matched, rank: matched.Risk}
			}
		}
	}
	if !d.plain.result.Alert && s.attributeWitness(result) {
		// Document-level source classification still wins. This fallback
		// is only evidence for the ordinary text view.
		d.plain = payloadCandidate{result: *result, rank: result.Risk}
	}
	if !d.plain.result.Alert && !d.checkedInterruption && interruptedFieldMask(&s.ws.sc.Stats.RawByteMask) {
		d.checkedInterruption = true
		if s.fieldWitness(result) {
			d.plain = payloadCandidate{result: *result, rank: result.Risk}
		}
	}
	d.serialized |= result.SerializedContent
	d.bytes += len(s.bytes)
}

func (m *Model) canReuseDocumentPredictions() bool {
	_, builtin := m.lexical.(*quantizedLexical)
	return !featureplan.Eager && (m.lexical == nil || builtin)
}

// Only the prediction can be shared. The summary, evidence and
// current logical offsets must always belong to this interval.
type segmentPrediction struct {
	keys    vecplan.LexicalKeys
	span    SegmentSpan
	initial ragel.ContextFlag
	vector  PVec2x
	verdict Prediction
}
type segmentPredictions struct {
	entries [8]segmentPrediction
	next    int
}

func (c *segmentPredictions) predict(m *Model, s *payloadStream, part SegmentSpan, initial ragel.ContextFlag) Prediction {
	s.projectSegment(part, initial)
	if s.err != nil {
		return Prediction{}
	}
	// Two occurrences can share a posterior only when all model
	// coordinates and the ordered residual keys agree.
	keys := &s.ws.segmentSignal.keys
	short := len(s.bytes) <= 96
	if short {
		for i := range c.entries {
			e := &c.entries[i]
			prev := e.span
			if prev.End-prev.Start == len(s.bytes) && e.initial == initial &&
				prev.Kind == part.Kind && prev.StartsFence == part.StartsFence && e.vector == s.vector &&
				e.keys.Count == keys.Count && slices.Equal(e.keys.Index[:e.keys.Count], keys.Index[:keys.Count]) {
				return e.verdict
			}
		}
	}
	p := m.predictAcquired(s.vector[:], &s.ws.segmentSignal, false, true, nil, nil)
	if short {
		e := &c.entries[c.next]
		e.keys.Count = keys.Count
		copy(e.keys.Index[:], keys.Index[:keys.Count])
		e.initial, e.span, e.vector, e.verdict = initial, part, s.vector, p
		c.next = (c.next + 1) % len(c.entries)
	}
	return p
}

// Still scan every segment exactly once. Recompute all witnesses in
// the current track and compare the candidates in their original order.
func (m *Model) detectDocument(s *payloadStream) (PayloadDetection, error) {
	var doc payloadDocument
	var cache segmentPredictions
	for {
		part, initial, ok := s.scanSegment()
		if !ok {
			break
		}
		p := cache.predict(m, s, part, initial)
		if s.err != nil {
			break
		}
		result := segmentDecision(s.engine, &s.sum, s.sum.span, doc.segments, &p)
		doc.observe(s, &result)
	}
	if s.err != nil {
		return doc.incomplete(), s.err
	}
	return doc.finishRaw(s.raw, &s.islandGate), nil
}
