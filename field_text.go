package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// TextFieldPlan subscribes chosen text productions to complete payload
// observations on the effective field spelling. Unselected fields keep
// their ordinary contracts. Selected constants use the same full facts
// as other model inputs, including the independent wide observation.
// The plan is immutable and can be shared among concurrent sessions.
type TextFieldPlan struct{ plan *ragel.FlowPlan }

// CompileTextFields selects physical productions, for example
// plans.FlowCookieName and plans.FlowCookieValue. Valid roles are query,
// form, cookie and response cookie names and values, JSON names, strings
// and literals, body, part headers and part data. Identical subscriptions
// share one action and one model projection per occurrence.
func CompileTextFields(parts ...ragel.FlowPart) (*TextFieldPlan, error) {
	var mask uint64
	for _, part := range parts {
		if part == ragel.FlowContent || part >= 64 {
			return nil, errFieldSubscription
		}
		mask |= 1 << part
	}
	if mask == 0 {
		return nil, errFieldSubscription
	}
	p, err := compileFieldSubscriptions(true, mask)
	if err != nil {
		return nil, err
	}
	return &TextFieldPlan{p}, nil
}

var errFieldSubscription = errors.New("secvec: expected at least one supported text field")

func (p *TextFieldPlan) resolve() (*ragel.FlowPlan, error) { return p.plan, nil }

// ResetTextFacts enables one compiled set of complete field observations.
// The model reads the spelling selected by the transport. FieldResult.Facts
// retains the original role, physical range and both grammar tracks.
// ObserveActions can capture detached payload and detailed content facts.
func (s *FieldSession) ResetTextFacts(p *TextFieldPlan, kind ragel.FlowKind, base int, emit func(FieldResult)) error {
	if p == nil || p.plan == nil {
		return errFieldSubscription
	}
	if err := s.session.bind(p.resolve, kind, base, nil, emit); err != nil {
		return err
	}
	s.retainObservations()
	return nil
}
func (s *FieldSession) retainObservations() {
	if s.owned == nil {
		s.owned = new(payloadCapture)
	}
	s.session.consumer.keep = s.owned
}
