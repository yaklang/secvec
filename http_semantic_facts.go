//go:build minirehs_regions

package secvec

import (
	"errors"
	"slices"
)

// HTTPSemanticSource identifies a scoreable value. Rank starts at one
// among all retained fields, including identifiers and unscored values.
// Index starts at zero in the request. Wire is empty for generated values.
type HTTPSemanticSource struct {
	Index, Rank int
	Location    ParamLocation
	// Container follows trace ownership. Framing is the shape seen by
	// the model. An embedded example can have different labels.
	Container, Framing string
	Wire               HTTPFieldSpan
}

type semanticFieldInput struct {
	source    HTTPSemanticSource
	parameter HTTPParamFacts
	readings  semanticMeasurements
}

// HTTPSemanticFacts stores the ordered teacher outputs, field and global
// observations, and the running peer sums and peaks from that same request.
// It contains no request data or reference to a teacher or scanner.
// Call Capture before reusing the workspace to retain these observations.
type HTTPSemanticFacts struct {
	Global   HTTPGlobalFacts
	fields   []semanticFieldInput
	peers    httpSemanticPeers
	selected int
}

// Len counts scoreable values. See HTTPSemanticRanking for excluded fields.
func (f *HTTPSemanticFacts) Len() int { return len(f.fields) }

func (f HTTPSemanticFacts) Capture() HTTPSemanticFacts {
	f.fields = slices.Clone(f.fields)
	return f
}

func (f *HTTPSemanticFacts) Source(i int) (HTTPSemanticSource, bool) {
	if f == nil || uint(i) >= uint(len(f.fields)) {
		return HTTPSemanticSource{}, false
	}
	return f.fields[i].source, true
}

func (f *HTTPSemanticFacts) Parameter(i int) (HTTPParamFacts, bool) {
	if f == nil || uint(i) >= uint(len(f.fields)) {
		return HTTPParamFacts{}, false
	}
	field := &f.fields[i]
	index, ok := field.parameter.Index()
	if !ok || index != field.source.Index {
		return HTTPParamFacts{}, false
	}
	return field.parameter, true
}

// ProjectInto rebuilds one vector by zero-based scoreable ordinal. The
// destination is unchanged on missing evidence or an invalid ordinal.
func (f *HTTPSemanticFacts) ProjectInto(i int, dst *HTTPSemanticVector) bool {
	if dst == nil || f == nil || uint(i) >= uint(len(f.fields)) || !f.peers.seen || f.selected < len(f.fields) {
		return false
	}
	a := &f.fields[i]
	var field HTTPParamVector
	var global HTTPGlobalVector
	if !a.parameter.ProjectInto(&field) || !f.Global.ProjectInto(&global) {
		return false
	}
	*dst = HTTPSemanticVector{}
	a.readings.project(dst, &field, &global, httpProjectionFull)
	f.peers.finish(dst, len(f.fields), f.selected)
	return true
}

// SemanticFactsInto requests all semantic inputs in one native detection.
// It runs the supplied payload teacher but no optional request forest.
// Best and Bound therefore have no margins. The returned facts borrow w.
// Incomplete values and scalars stay in the counts and produce no vector.
func (d *HTTPDetector) SemanticFactsInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPSemanticWorkspace, input HTTPInputState, teacher *PayloadSemanticRankModel) (DetectionResult, HTTPSemanticRanking, HTTPSemanticFacts, error) {
	if w != nil {
		w.selected = false
		w.exported = w.exported[:0]
	}
	if w == nil || teacher == nil || teacher.joint == nil {
		r := DetectionResult{Review: true}
		r.Coverage.InputBytes = len(raw)
		r.summarize()
		return r, HTTPSemanticRanking{}, HTTPSemanticFacts{}, errors.New("secvec: semantic workspace and teacher required")
	}
	x := &w.work
	x.views.snapshot = true
	x.views.observed = x.views.observed[:0]
	defer func() { x.views.snapshot = false }()
	r, err := w.observe(d, raw, cfg, profile, input, teacher, httpProjectionFull)
	if err != nil {
		return r, HTTPSemanticRanking{}, HTTPSemanticFacts{}, err
	}
	if len(x.views.observed) != len(x.out) {
		return r, HTTPSemanticRanking{}, HTTPSemanticFacts{}, errors.New("secvec: missing semantic ranks")
	}
	q, peers := projectHTTPValues(x, teacher, w)
	if len(w.exported) != q.Scored || q.Scored != 0 && !x.aggregate.complete {
		return r, q, HTTPSemanticFacts{}, errors.New("secvec: incomplete semantic inputs")
	}
	for i := range w.exported {
		a := &w.exported[i]
		j, ok := a.parameter.Index()
		if !ok || j != a.source.Index || !a.parameter.context.routeKnown {
			return r, q, HTTPSemanticFacts{}, errors.New("secvec: missing semantic field")
		}
	}
	w.selected = true
	f := HTTPSemanticFacts{Global: x.aggregate, fields: w.exported, peers: peers, selected: len(x.out)}
	return r, q, f, w.state.values.visit(x, raw)
}
