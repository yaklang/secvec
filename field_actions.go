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
	retained   *payloadCapture
	generation uint64
	Identity   ragel.FlowIdentity
	Role       ragel.Role
	Start, End int
	State      FieldState
	Missing    projector.Requirement
	Actions    ragel.FlowActions
	// Source aliases Actions on an unchanged spelling when subscribed.
	Source    ragel.FlowActions
	HasSource bool
}

// ObserveActions subscribes to already-declared action results after Reset
// and before any bytes have been consumed. It never requests an extra pass.
// Reset detaches the subscriber. Only bound productions emit results.
func (s *FieldSession) ObserveActions(emit func(FieldActionFacts)) error {
	if s == nil || s.session.consumer.observe == nil || s.session.cursor.Done() || s.session.cursor.Stats().WireBytes != 0 {
		return errors.New("secvec: bind field actions before feeding the session")
	}
	s.session.consumer.actions = emit
	return nil
}
