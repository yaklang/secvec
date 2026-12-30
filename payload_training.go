//go:build secvec_training

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// WalkPayloadContext projects training observations without consulting
// any prediction, label or lexical model. Available only in training builds.
func WalkPayloadContext(raw []byte, emit func([payloadContextDim]float32) error) error {
	if len(raw) == 0 || emit == nil {
		return errors.New("secvec: missing payload or training output")
	}
	var session FieldSession
	var vec PVec2x
	var st ragel.StreamStats
	var gotVec, gotStats bool
	if err := session.ResetPayloadFacts(0, func(r FieldResult) {
		if v, ok := r.Vector(); ok {
			vec, gotVec = v, true
		}
	}); err != nil {
		return err
	}
	if err := session.ObserveActions(func(fa FieldActionFacts) {
		st, gotStats = fa.Actions.Statistics(), true
	}); err != nil {
		return err
	}
	if _, err := session.Feed(raw, true); err != nil {
		return err
	}
	if !gotVec || !gotStats {
		return ErrProjectionUnavailable
	}
	var sum segmentSummary
	return emit(contextInputs(&vec, &st, &sum))
}
