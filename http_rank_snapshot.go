//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

// HTTPRankFacts is one admitted occurrence, including identifiers and empty
// values. No input, projected vector, score, or workspace survives in it.
// Copies share only frozen model evidence. Source is the physical envelope,
// including the original encoding of a derived field.
type HTTPRankFacts struct {
	Source                       FieldWitness
	Location                     ParamLocation
	Index                        int
	Identifier                   bool
	State                        FieldState
	Signals                      FieldSignals
	Spelling                     ragel.ActionSpelling
	Window                       ragel.SyntaxWindow
	Status, RawStatus, Transform ragel.GrammarStatus
	role                         ragel.Role
	token, width, derived        int
	model                        *PayloadObservation
	scalar                       *ragel.ViewFacts
}

type rankFactSubscription struct {
	commit payloadCapture
	emit   func(HTTPRankFacts, float32)
}

// ObserveRankFacts requests a detached record at the rank boundary. The
// second argument is the live score for comparison, not an input to replay.
// Unlike ObserveActions this does not force actions or change gate decisions.
// The subscription lasts until replaced, disabled with nil, or Close.
func (w *HTTPRegionWorkspace) ObserveRankFacts(emit func(HTTPRankFacts, float32)) {
	if emit == nil {
		w.rankFacts = nil
		return
	}
	w.rankFacts = &rankFactSubscription{emit: emit}
}

func (s *rankFactSubscription) publish(res *FieldResult, idx int, loc ParamLocation, name bool, score float32, win ragel.SyntaxWindow) {
	f := res.liveFacts()
	a := HTTPRankFacts{Index: idx, Location: loc, Identifier: name, State: res.State,
		Signals: res.Signals, Window: win, Spelling: res.Spelling,
		Source: FieldWitness{Identity: res.Identity, RawStart: f.RawStart, RawEnd: f.RawEnd, View: res.View},
		Status: f.Status, RawStatus: f.Raw.Status, Transform: f.Derived.Transform,
		token: res.constant, width: f.Raw.Bytes, derived: f.Derived.Bytes, role: res.Projection.Role}
	if res.State == FieldReady {
		if v := &s.commit.output; v.ready && v.start == f.RawStart && v.end == f.RawEnd {
			a.model = new(PayloadObservation)
			*a.model = *v
		} else {
			a.scalar = new(ragel.ViewFacts)
			if res.View == ragel.RawView {
				*a.scalar = f.Raw
			} else {
				*a.scalar = f.Derived
			}
		}
	} else if res.State == FieldConstant {
		a.role = flowValue
	}
	s.emit(a, score)
}

// Project reconstructs the complete field prefix and ownership mask from
// facts. Message coordinates remain the responsibility of the HTTP owner.
// An empty value participates in ordering without a model-ready projection.
func (a *HTTPRankFacts) Project() (p projector.Projection, ok bool) {
	if a == nil || a.role == 0 || a.width <= 0 {
		return
	}
	f := ragel.FieldFacts{RawStart: a.Source.RawStart, RawEnd: a.Source.RawEnd}
	f.Raw.Bytes = a.width
	f.Derived.Bytes = a.derived
	f.Derived.Transform = a.Transform
	view := a.Source.View
	if view != ragel.RawView {
		f.Derived.View = view
	}
	var v PVec2x
	switch {
	case a.State == FieldConstant && a.token > 0 && a.token <= fieldplan.ProtocolBook().Len():
		v = projectProtocolFacts(fieldplan.ProtocolBook().Column(a.token))
	case a.State == FieldReady && a.model != nil:
		v, ok = a.model.Vector()
		if !ok {
			return
		}
	case a.State == FieldReady && a.scalar != nil:
		if view == ragel.RawView {
			f.Raw = *a.scalar
		} else {
			f.Derived = *a.scalar
		}
		if !projector.IntoBound(&f, a.role, view, &p) {
			return p, false
		}
		return p, p.Complete()
	default:
		return
	}
	projector.CommitColumn(&p, &f, a.role, a.Source.Identity, view, 0, (*[128]float32)(&v), 0)
	return p, p.Complete()
}

// Rank evaluates the original ranking policy on freshly projected facts.
// A nil ranker uses evidence ordering. Invalid or partial rows are rejected.
func (a *HTTPRankFacts) Rank(r *HTTPRegionRanker) (float32, bool) {
	if a == nil {
		return 0, false
	}
	p, ok := a.Project()
	if !ok && (a.State != FieldEmpty || a.width != 0) {
		return 0, false
	}
	v := (*PVec2x)(&p.Vector)
	risk := maxParamSlotAttack(v)
	if a.Identifier {
		return .01 + .02*risk, true
	}
	return rankFieldPrefix(r, v, httpRegionScore(v, risk), nil, nil), true
}
