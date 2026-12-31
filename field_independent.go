package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// FieldSignals contains independent, scope-checked facts. A vector score,
// an arbitrary domain suffix or a keyword alone cannot supply these facts.
type FieldSignals struct {
	Callback      bool
	CallbackTrack ragel.TrackKind
}

func fieldSignals(out ragel.FlowOutput, part ragel.FlowPart) (s FieldSignals) {
	switch part {
	case plans.FlowCookieValue, plans.FlowFormValue, plans.FlowQueryValue, plans.FlowJSONString, plans.FlowPartData, plans.FlowBody:
	default:
		return
	}
	a, ok := out.Actions()
	if !ok || a.Status() != 0 {
		return
	}
	spelling := out.ActionSpelling()
	if spelling.Sampled || spelling.Reduced {
		return
	}
	_, ids := declaredPayload()
	f := a.Results()
	for _, track := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
		if f.Available(track) && f.Flag(track, ids.flags.callbackEndpoint) {
			return FieldSignals{Callback: true, CallbackTrack: track}
		}
	}
	return
}
