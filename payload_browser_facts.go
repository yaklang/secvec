package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"sync"
)

// Browser facts are view-specific. This projection can consume a normal
// FlowOutput or a standalone plan requesting just the browser columns.
type browserFacts struct {
	start, end        int
	view              ragel.GrammarView
	forms             uint64
	sameOrigin, known bool
}

var browserTracks = sync.OnceValues(func() (*ragel.TrackClassifier, error) {
	forms, err := vecplan.BrowserForms()
	if err != nil {
		return nil, err
	}
	return ragel.CompileTrackClassifier(forms, ragel.TrackMaskRaw, 0)
})
var browserActions = sync.OnceValues(func() (*ragel.FlowActionPlan, error) {
	classifier, err := browserTracks()
	if err != nil {
		return nil, err
	}
	var observe error
	p, err := ragel.CompileMergedWithOptions(nil, ragel.ModuleFunc{ModuleName: "browser_text", Build: func(b *ragel.Builder) { observe = b.ObserveClassifier(classifier) }})
	if err != nil {
		return nil, err
	}
	if observe != nil {
		return nil, observe
	}
	return ragel.CompileFlowActions(p, ragel.FlowActionSpec{MaxBytes: 4096})
})

func browserBinding(part ragel.FlowPart, role ragel.Role) (ragel.FlowBinding, error) {
	actions, err := browserActions()
	if err != nil {
		return ragel.FlowBinding{}, err
	}
	b := ragel.FlowBinding{Part: part, Role: role, Actions: actions, Effective: part != ragel.FlowContent}
	if part == plans.FlowJSONString {
		b.Phrase, err = vecplan.EqualOriginPhrase()
	}
	return b, err
}

var browserPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	var schema ragel.FlowSchema
	seen := map[ragel.FlowPart]bool{}
	for _, source := range plans.Sources() {
		if source.Kind != plans.FlowPayload && source.Kind != plans.FlowForm && source.Kind != plans.FlowRequest {
			continue
		}
		schema.Sources = append(schema.Sources, source)
		for _, port := range source.Bindings {
			if seen[port.Part] {
				continue
			}
			seen[port.Part] = true
			b := ragel.FlowBinding{Part: port.Part, Role: flowWire}
			var err error
			switch port.Part {
			case ragel.FlowContent:
				b, err = browserBinding(port.Part, flowScalar)
			case plans.FlowFormValue:
				b, err = browserBinding(port.Part, flowForm)
			case plans.FlowJSONString:
				b, err = browserBinding(port.Part, flowValue)
			}
			if err != nil {
				return nil, err
			}
			schema.Bindings = append(schema.Bindings, b)
		}
	}
	return ragel.CompileFlow(schema)
})

func browserProjection(o ragel.FlowOutput) browserFacts {
	id := o.Identity()
	f := o.Facts()
	r := browserFacts{start: f.RawStart, end: f.RawEnd}
	if id.Discontinuous || f.Raw.Bytes != r.end-r.start || f.Status&(ragel.Truncated|ragel.Overflow|ragel.Pending) != 0 {
		return r
	}
	view := &f.Raw
	switch id.Part {
	case ragel.FlowContent:
	case plans.FlowFormValue, plans.FlowJSONString:
		view = &f.Derived
		r.view = view.View
		if r.view == ragel.RawView {
			return r
		}
	default:
		return r
	}
	a, ok := o.Actions()
	classifier, err := browserTracks()
	if !ok || err != nil || a.Status() != 0 || a.Statistics().BytesTotal != view.Bytes {
		return r
	}
	acts := a.Results()
	r.forms, r.known = acts.Classes(ragel.TrackRaw, classifier)
	if view.Transform != 0 || view.Delivery != 0 {
		r.known = false
	}
	if id.Part == plans.FlowJSONString {
		q, ok := o.Phrase(r.view)
		r.known = r.known && ok && q.Status == 0
		r.sameOrigin = q.Output != 0
	} else if view.Bytes > 256 {
		r.forms &^= vecplan.BrowserShiftedFrame
	}
	return r
}
func (f browserFacts) originDiagnostic() (bool, bool) {
	return f.known && f.view == ragel.JSONView && f.forms&vecplan.BrowserOriginMessage != 0 && !f.sameOrigin, f.known
}
func (f browserFacts) shiftedDocument() (bool, bool) {
	return f.known && f.forms&vecplan.BrowserShiftedFrame != 0, f.known
}
