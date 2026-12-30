//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPReviewFacts is one retained review input, in candidate order.
// The rank is relative to the selected fields. Index reports the original
// field ordinal. The two underlying observations must refer to that same
// ordinal. Neither a previous verdict nor a review vector is retained.
type HTTPReviewFacts struct {
	parameter HTTPParamFacts
	value     HTTPValueFacts
	window    ragel.SyntaxWindow
	cues      reviewCues
	rank      int
	veto      bool
}

func (f *HTTPReviewFacts) Index() (int, bool) {
	if f == nil || f.rank < 0 {
		return 0, false
	}
	id, known := f.parameter.Index()
	origin, ok := f.value.Index()
	if !known || !ok || origin != id {
		return 0, false
	}
	return id, true
}

// ProjectInto rebuilds the 192 inputs and the two independent permissions.
// It cannot resolve a request. Missing inputs leave dst untouched.
func (f *HTTPReviewFacts) ProjectInto(dst *HTTPReviewCandidate) bool {
	if dst == nil {
		return false
	}
	if _, ok := f.Index(); !ok {
		return false
	}
	var v HTTPValueVector
	var field HTTPParamVector
	if !f.value.ProjectInto(&v) || !f.parameter.ProjectInto(&field) {
		return false
	}
	*dst = HTTPReviewCandidate{Field: f.rank}
	dst.project(&v, &field, f.window, &f.cues)
	dst.MayPass = dst.MayPass && !f.veto
	return true
}

// ReviewFactsInto runs the filter once, retaining only eligible candidates.
// The returned slices borrow w. Copy the fact values before reusing w.
// A review with no candidates has no field-level resolution permission.
func (f *HTTPFilter) ReviewFactsInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPFilterResult, []HTTPReviewCandidate, []HTTPReviewFacts, error) {
	if w == nil {
		return HTTPFilterResult{}, nil, nil, errors.New("secvec: HTTP region workspace required")
	}
	params, values := &w.views, &w.values
	params.snapshot, values.snapshot = true, true
	params.observed = params.observed[:0]
	values.retained = values.retained[:0]
	w.reviewInputs = w.reviewInputs[:0]
	defer func() { params.snapshot, values.snapshot = false, false }()
	r, c, err := f.ReviewCandidatesInto(raw, cfg, profile, w)
	if err != nil || len(c) == 0 {
		return r, c, nil, err
	}
	if len(c) != len(w.reviewInputs) {
		return r, nil, nil, errors.New("secvec: incomplete review observations")
	}
	return r, c, w.reviewInputs, nil
}

func (w *HTTPRegionWorkspace) captureReview(rank, slot int, r *HTTPRegion, cues reviewCues, veto bool) error {
	if uint(rank) >= uint(len(w.views.observed)) || uint(slot) >= uint(len(w.values.retained)) {
		return errors.New("secvec: missing review slot")
	}
	f := HTTPReviewFacts{rank: rank, parameter: w.views.observed[rank], value: w.values.retained[slot], window: r.Window, cues: cues, veto: veto}
	if j, ok := f.Index(); !ok || j != r.Index || !f.parameter.context.routeKnown {
		return errors.New("secvec: incomplete review field")
	}
	w.reviewInputs = append(w.reviewInputs, f)
	return nil
}

// Preserve provenance separately from the pooled coordinates. In
// particular a field may carry classification evidence without a
// corresponding syntax event on the selected track.
type reviewCues struct {
	tracks                                                                        httpReviewTracks
	redirect, obfuscated, bare, canary, template, eventAttr, passive, sqlEvidence bool
	verifiedSyntax, cleanBare, uncorroborated, navigation, path                   bool
}

func (s *httpValueSlot) reviewCues(loc ParamLocation) reviewCues {
	return reviewCues{tracks: s.tracks, redirect: s.redirect, obfuscated: s.obfuscated, bare: s.bare, canary: s.canary, template: s.template,
		eventAttr: s.eventAttr, passive: s.passive, sqlEvidence: s.sqlEvidence, verifiedSyntax: s.hasVerifiedSyntax(), cleanBare: s.cleanBare,
		uncorroborated: s.uncorroborated, navigation: s.navigation, path: loc == LocPath}
}
func (a *HTTPReviewCandidate) project(v *HTTPValueVector, field *HTTPParamVector, w ragel.SyntaxWindow, c *reviewCues) {
	reviewAll.fill(a.Vector[:], v, field, w, c)
	a.MayPass = c.mayPass(v, field)
	a.MayAlert = c.tracks.mayAlert(v)
}
