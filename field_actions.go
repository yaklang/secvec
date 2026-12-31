package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// FieldActionFacts is a synchronous view of a single committed occurrence.
// Coordinates are half-open, relative to the session base. For discontinuous
// inputs they describe the envelope. The Actions handle expires when the
// callback returns. Retain its Statistics copy or individual scalar results.
type FieldActionFacts struct {
	View       ragel.GrammarView
	retained   *payloadCapture
	generation uint64
	Identity   ragel.FlowIdentity
	Role       ragel.Role
	Start, End int
	State      FieldState
	Missing    projector.Requirement
	Actions    ragel.FlowActions
	// Source is the unsampled model input, which may already be decoded.
	// Original is the complete transport spelling, before that transform.
	// They are borrowed for the same notification as Actions. Neither
	// requests new work or substitutes a selected window for the whole.
	Source      ragel.FlowActions
	HasSource   bool
	Original    ragel.FlowActions
	HasOriginal bool
}

// ActionRawSpan maps an action interval to the absolute envelope in
// the transport. It is available only during the originating detailed
// subscription and cannot be used to retrieve or reparse bytes.
func (f FieldActionFacts) ActionRawSpan(from, to int) (int, int, bool) {
	k := f.retained
	if k == nil || !k.active || k.generation != f.generation {
		return 0, 0, false
	}
	return k.field.ActionRawSpan(from, to)
}

// ObserveActions subscribes to already-declared action results after Reset
// and before any bytes have been consumed. It never requests an extra pass.
// Reset detaches the subscriber. Only bound productions emit results.
func (s *FieldSession) ObserveActions(emit func(FieldActionFacts)) error {
	if s == nil || (s.session.consumer.observe == nil && s.session.consumer.observePtr == nil) || s.session.cursor.Done() || s.session.cursor.Stats().WireBytes != 0 {
		return errors.New("secvec: bind field actions before feeding the session")
	}
	s.session.consumer.actions = emit
	return nil
}
