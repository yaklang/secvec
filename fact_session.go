package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Only the framing adapter owns an input cursor. A user of the
// projections cannot obtain its unread suffix, prior values or scratch.
type fieldSession struct {
	cursor   ragel.FlowCursor
	consumer fieldProjection
}

// ResetProjection selects the compact result contract for this message.
// Only the detached projection is delivered. Reset or ResetPayloadFacts
// is required for detailed action observations.
func (s *FieldSession) ResetProjection(kind ragel.FlowKind, base int, dst ProjectionSink) error {
	if scorer, ok := dst.(*FieldScorer); ok && (scorer == nil || scorer.Model == nil || scorer.Dst == nil) {
		return errors.New("secvec: field scoring requires both a model and a result sink")
	}
	return s.session.begin(kind, base, dst, nil)
}

// ResetFacts runs framing and grammar subscriptions only. Wire coverage
// remains available but the absence of projections is explicit.
func (s *FieldSession) ResetFacts(kind ragel.FlowKind, base int) error {
	plan, err := compiledFieldPlan()
	if err != nil {
		return err
	}
	if err = s.session.cursor.Reset(plan, kind, base, nil); err != nil {
		return err
	}
	s.session.consumer = fieldProjection{fold: s.session.consumer.fold}
	return nil
}

func (s *fieldSession) begin(kind ragel.FlowKind, base int, dst ProjectionSink, observe func(FieldResult)) error {
	return s.bind(compiledFieldPlan, kind, base, dst, observe)
}

// ResetHTTP subscribes all HTTP semantic fields (path, query, form, JSON,
// cookies, headers, multipart parts, body and opaque regions) to full 128d
// single-pass vector projection directly from minirehs facts.
func (s *FieldSession) ResetHTTP(kind ragel.FlowKind, base int, emit func(FieldResult)) error {
	return s.session.bind(compiledFullHTTPPlan, kind, base, nil, emit)
}

// resetHTTPPtr is the internal zero-copy variant of ResetHTTP used by HTTP
// detectors. It keeps the exact dictionary and fragment evidence but
// does not request Item.Value or object assignment depth. The result is
// borrowed for the duration of the callback.
func (s *FieldSession) resetHTTPPtr(kind ragel.FlowKind, base int, emit func(*FieldResult)) error {
	return s.session.bindPtr(compiledDetectorPlan, kind, base, emit)
}

func (s *fieldSession) bindPtr(resolve func() (*ragel.FlowPlan, error), kind ragel.FlowKind, base int, observePtr func(*FieldResult)) error {
	if observePtr == nil {
		return errors.New("secvec: field output is required")
	}
	plan, err := resolve()
	if err != nil {
		return err
	}
	if err = s.cursor.Reset(plan, kind, base, &s.consumer); err != nil {
		return err
	}
	if c := &s.consumer; c.observePtr != nil && c.observe == nil && c.dst == nil &&
		c.keep == nil && c.actions == nil && c.orderedSignal == nil {
		c.observePtr = observePtr
		c.refocus = false
		c.hasWide = false
		c.hasActMeta = false
		c.profile = 0
		c.coverage = ProjectionProgress{}
		c.res.factsRef = nil
		c.res.HasItem = false
		c.res.liveStats = nil
		c.res.liveSummary = nil
		c.res.deferredSketch = ragel.DeferredSketch12{}
		return nil
	}
	s.consumer = fieldProjection{observePtr: observePtr, fold: s.consumer.fold}
	return nil
}

func (s *fieldSession) bind(resolve func() (*ragel.FlowPlan, error), kind ragel.FlowKind, base int, dst ProjectionSink, observe func(FieldResult)) error {
	if dst == nil && observe == nil {
		return errors.New("secvec: field output is required")
	}
	plan, err := resolve()
	if err != nil {
		return err
	}
	if err = s.cursor.Reset(plan, kind, base, &s.consumer); err != nil {
		return err
	}
	s.consumer = fieldProjection{dst: dst, observe: observe, fold: s.consumer.fold}
	return nil
}

func (s *FieldSession) resetPayloadDetect(base, rawLen int, signal *lexicalSignal, emit func(FieldResult)) error {
	resolve := compiledObservationPlan
	if signal != nil {
		resolve = compiledPayloadDetectPlan
	}
	if err := s.session.bind(resolve, plans.FlowPayload, base, nil, emit); err != nil {
		return err
	}
	s.session.consumer.orderedSignal = signal
	if signal != nil || rawLen > vecplan.DocumentViewLimit {
		if err := s.session.cursor.ExpectSingleField(rawLen); err != nil {
			return err
		}
	}
	s.retainObservations()
	return nil
}

func (s *fieldSession) feed(data []byte, final bool) (int, error) {
	return s.cursor.Feed(data, final)
}

func (s *fieldSession) runFlow(plan *ragel.FlowPlan, kind ragel.FlowKind, base int, sink ragel.FlowSink, data []byte, expectSingle bool) (int, bool, error) {
	if err := s.cursor.Reset(plan, kind, base, sink); err != nil {
		return 0, false, err
	}
	if expectSingle {
		if err := s.cursor.ExpectSingleField(len(data)); err != nil {
			return 0, false, err
		}
	}
	n, err := s.cursor.Feed(data, true)
	return n, s.cursor.Done(), err
}

func (s *fieldSession) coverage() ProjectionProgress {
	result := s.consumer.coverage
	result.status |= s.cursor.Status()
	return result
}

func (s *FieldSession) resolveDeferredSketch(off uint32, nwords uint16, packed uint16) ragel.DeferredSketch12 {
	return s.session.cursor.ResolveDeferredSketch(off, nwords, packed)
}

func (s *FieldSession) resolveZeroTrans(zeroIdx int32) *[36]uint16 {
	return s.session.cursor.ResolveZeroTrans(zeroIdx)
}

func (s *FieldSession) resolveZeroAuxBytes(off uint32, length uint16) []byte {
	return s.session.cursor.ResolveZeroAuxBytes(off, length)
}
