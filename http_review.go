//go:build minirehs_regions

package secvec

import (
	_ "embed"
	"errors"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// HTTPReviewVector is local to one retained field. The trained schema is
// 0..159 value, 160..167 dense syntax window, 168..177 role/shape,
// 178..183 field evidence and 184..191 origin flags. No field names,
// route, raw bytes, sibling counts, key sketches or previous scores.
type HTTPReviewVector [192]float32

// Preserve track identity while the scanner owns each lane. A positive
// pooled feature can originate in another track or in a heuristic.
type httpReviewTracks struct {
	blockPass, command, subshell, binary, expression bool
}

func (s *httpValueSlot) captureReviewTracks(sc *ragel.Scratch, e *payloadRulesEngine) {
	v, t := &s.vector, &s.tracks
	if v.decoded() {
		if v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 {
			t.command = sc.TrackChainHits(ragel.TrackDecoded, e.ids.cmdShellExec) > 0
			t.subshell = sc.TrackChainHits(ragel.TrackDecoded, e.ids.cmdSubshell) > 0
			t.binary = sc.TrackChainHits(ragel.TrackDecoded, e.ids.cmdUnixDirect) > 0
		}
		if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
			t.expression = sc.TrackChainHits(ragel.TrackDecoded, e.ids.sstiExprGadget) > 0
		}
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !v.decoded() {
			break
		}
		if (v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0) &&
			(sc.TrackChainHits(tr, e.ids.xssPseudoProto) > 0 || sc.TrackChainHits(tr, e.ids.xssDirectCall) > 0) ||
			v[Dim2xEvasionPackerObfusc] > 0 && sc.TrackChainHits(tr, e.ids.packerObfusc) > 0 {
			t.blockPass = true
		}
	}
}

// HTTPReviewCandidate is an offline diagnostic and training view. Field
// indexes Regions.Fields. Permission to resolve is independent of the model.
type HTTPReviewCandidate struct {
	Vector            HTTPReviewVector
	Field             int
	MayPass, MayAlert bool
}

type httpReviewFacts struct {
	inline              bool
	requestScore        *float64
	cues                int
	conflict, blockPass bool
}

// ReviewCandidatesInto runs ScreenInto once and exposes eligible evidence
// for training or auditing. The slice borrows the workspace. Empty candidates
// on a REVIEW mean the request must remain unresolved.
func (f *HTTPFilter) ReviewCandidatesInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPFilterResult, []HTTPReviewCandidate, error) {
	return f.reviewCandidatesInto(raw, cfg, profile, w, nil, false)
}

func (f *HTTPFilter) reviewCandidatesInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, score *float64, inline bool) (HTTPFilterResult, []HTTPReviewCandidate, error) {
	facts := httpReviewFacts{requestScore: score, inline: inline}
	r, err := f.filter(raw, cfg, profile, w, true, &facts)
	if err != nil || !r.Review || r.Alert || r.Incomplete || r.Signals != 0 || facts.conflict ||
		cfg.DisableWindows || facts.cues == 0 || facts.cues > len(r.Regions.Fields) ||
		r.Regions.MaxDeselected >= minHTTPValueRank {
		return r, nil, err
	}
	w.review = w.review[:0]
	for i, rank := range w.top.Finish() {
		field := &r.Regions.Fields[i]
		// Below this cut the filter deliberately does not refresh the slot.
		if field.Vector[DimHTTPParamRisk] < minHTTPValueRisk {
			continue
		}
		s := &w.values.slots[rank.Slot]
		if s.vector[DimValueMixed] != 0 || field.Vector[DimHTTPParamComplete] == 0 ||
			field.Vector[DimHTTPParamContainerConflict] != 0 || field.Vector[DimHTTPParamIncomplete] != 0 {
			return r, nil, nil
		}
		w.review = append(w.review, HTTPReviewCandidate{Field: i})
		a := &w.review[len(w.review)-1]
		if inline {
			a.MayPass = s.reviewMayPass(field)
			a.MayAlert = s.reviewMayAlert()
		} else {
			a.capture(s, field)
		}
		if facts.blockPass {
			a.MayPass = false
		}
	}
	// Even a low-ranked cue evicted by top-K can change the result.
	if len(w.review) != facts.cues {
		return r, nil, nil
	}
	return r, w.review, nil
}

func (a *HTTPReviewCandidate) capture(s *httpValueSlot, r *HTTPRegion) {
	reviewAll.put(a.Vector[:], s, r)
	a.MayPass = s.reviewMayPass(r)
	a.MayAlert = s.reviewMayAlert()
}

// An automatic pass is restricted to metadata-like collisions. Do not let
// the forest dismiss protocol, credential or independent execution evidence.
func (s *httpValueSlot) reviewMayPass(r *HTTPRegion) bool {
	if s.isVerifiedBenignSyntax(r) {
		return true
	}
	v := &s.vector
	if r.Location == LocPath || s.redirect || s.obfuscated || s.canary || s.template || s.sqlEvidence ||
		v[DimValueNewControls] != 0 || v[DimValueNUL] != 0 || v[DimValueInvalidUTF8] != 0 ||
		v[DimValueControls] != 0 || r.Vector.Role() == HTTPRoleCredential || r.Vector.Role() == HTTPRoleToken || isNavigationTarget(r.Name) {
		return false
	}
	if s.tracks.blockPass || s.tracks.command || s.tracks.subshell || s.tracks.expression {
		return false
	}
	if s.bare && !s.cleanBare && (v[DimValueJSON] == 0 || r.Vector[DimHTTPParamDepth] <= .125 || v.decoded() ||
		v[DimValueBackslash] != 0 || v[DimValueAt] != 0) {
		return false
	}
	const event = 1 << (DimPrimXSSEventProto - 24)
	const link = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubOpenRedirect-24)
	const packed = 1 << (Dim2xEvasionPackerObfusc - 24)
	if s.uncorroborated && singlePartialFamily(v[:]) {
		return true
	}
	if !singleFamily(v[:], event|link|packed) ||
		max(v[DimPrimXSSEventProto], v[Dim2xSubOpenRedirect], v[Dim2xEvasionPackerObfusc]) < minHTTPValueRisk {
		return false
	}
	if v[DimPrimXSSEventProto] >= minHTTPValueRisk && (v[DimValueNewBrackets] != 0 ||
		v[DimValueGrouping] != 0 || v[DimValueNewQuotes] != 0) {
		return false
	}
	if v[DimPrimSSRFNetScheme] >= minHTTPValueRisk && v[Dim2xSubOpenRedirect] < minHTTPValueRisk {
		return false
	}
	return true
}

// A positive score alone cannot create an alert. Require a matching chain
// and newly exposed syntax in the same value, never in another field.
func (s *httpValueSlot) reviewMayAlert() bool {
	v := &s.vector
	if !v.decoded() {
		return false
	}
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	// A single shell match can raise all three pooled coordinates.
	// Outside a path segment, require an independent executable or
	// subshell match. Form data often contains both operators and pairs.
	op, sep := has(DimValueNewOperators), has(DimValueNewSeparators)
	syntax := has(DimValueNewBrackets) || has(DimValueNewQuotes)
	command := has(Dim2xSubCMDiUnix) && has(DimPrimCmdShellMeta) && has(DimPrimCmdBinOS)
	template := has(Dim2xSubSSTIEngine) && has(DimPrimTemplateExpr)
	d := s.tracks
	if template && d.expression && syntax {
		return true
	}
	if !command || (!d.command && !d.subshell) {
		return false
	}
	if has(DimValuePath) {
		return syntax || op || sep
	}
	return (d.binary || d.subshell) && (syntax || op && sep)
}

// HTTPDetector is immutable. Use one HTTPRegionWorkspace per worker.
type HTTPDetector struct {
	filter    *HTTPFilter
	low, high httpTreeCut
}

//go:embed assets/http_review.svhf
var embeddedHTTPReview []byte

var defaultHTTPDetector = sync.OnceValues(func() (*HTTPDetector, error) {
	f, err := DefaultHTTPFilter()
	if err != nil {
		return nil, err
	}
	return NewHTTPDetector(f, embeddedHTTPReview)
})

// DefaultHTTPDetector returns the shared, opt-in inline classifier.
func DefaultHTTPDetector() (*HTTPDetector, error) { return defaultHTTPDetector() }

// NewHTTPDetector binds a trained SVHREV01 forest to its first-stage filter.
// Use the same scanner, models and ranking configuration used for training.
func NewHTTPDetector(f *HTTPFilter, data []byte) (*HTTPDetector, error) {
	if f == nil || f.request.forest == nil || f.decision.forest == nil {
		return nil, errors.New("secvec: HTTP detector requires initialized filter")
	}
	const width = len(HTTPReviewVector{})
	m, err := decodeHTTPForest(data, "SVHREV01", width, width)
	if err != nil {
		return nil, err
	}
	if m.weak >= m.high {
		return nil, errors.New("secvec: HTTP review requires separate operating points")
	}
	d := &HTTPDetector{filter: f, low: makeHTTPTreeCut(m, m.weak), high: makeHTTPTreeCut(m, m.high)}
	d.low.levels = compileHTTPTreeBlocks(m.trees)
	d.low.fields = planHTTPField(&d.low, &d.high)
	return d, nil
}

// HTTPReviewOutcome records what happened to a first-stage review.
type HTTPReviewOutcome uint8

const (
	HTTPReviewNotNeeded HTTPReviewOutcome = iota
	HTTPReviewProtected                   // coverage or independent evidence prevented resolution
	HTTPReviewPending                     // the model abstained
	HTTPReviewPassed
	HTTPReviewAlerted
)

// HTTPDetection embeds the final, mutually exclusive Alert and Review flags.
// A request passes only when both flags are false and DetectInto returned
// no error. The counters describe only the additional review work.
type HTTPDetection struct {
	HTTPFilterResult
	Outcome                   HTTPReviewOutcome
	ReviewFields, ReviewTrees int
}

// DetectInto is a single-call alternative to ScreenInto. Call it directly,
// without screening first. It never re-submits a payload to the scanner.
func (d *HTTPDetector) DetectInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPDetection, error) {
	return d.detectInto(raw, cfg, profile, w, nil)
}

func (d *HTTPDetector) detectInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, score *float64) (HTTPDetection, error) {
	if d == nil || d.filter == nil {
		return HTTPDetection{}, errors.New("secvec: initialized HTTP detector required")
	}
	// Keep complete vectors for downstream observers and public captures.
	inline := !featureplan.Eager && w != nil && w.semantic == nil && w.structure == nil && w.probe == nil &&
		w.audit.contentMin() == 0 && !w.values.shadowing && !w.values.edge && w.sampling.active == 0 && w.content.mode == ContentOff
	r, candidates, err := d.filter.reviewCandidatesInto(raw, cfg, profile, w, score, inline)
	if err != nil {
		return HTTPDetection{}, err
	}
	out := HTTPDetection{HTTPFilterResult: r}
	if r.Review {
		if w != nil && !r.Incomplete && r.PolicyViolation == 0 && r.Signals == 0 &&
			r.Regions.Stats.Smuggling == 0 && r.Regions.Stats.TrustHeaders == 0 && r.Regions.Stats.GhostBits == 0 &&
			r.Regions.Stats.SerializedContent != 0 && r.Regions.MaxDeselected < minHTTPValueRank &&
			w.resolveSerializedReview(&out) {
			return out, nil
		}
		d.resolve(&out, candidates, w, inline)
		if out.Review && len(candidates) == 1 {
			w.confirmReviewedField(&out, candidates[0].Field)
		}
	}
	return out, nil
}

// A plain outer carrier normally explains every serialization cue.
// A single ranked field may also own a complete inner operation.
func (w *HTTPRegionWorkspace) resolveSerializedReview(r *HTTPDetection) bool {
	if w == nil || r == nil || r.Evidence.Kind != 0 {
		return false
	}
	only, cues := -1, 0
	for i, rank := range w.top.Finish() {
		if uint(i) >= uint(len(r.Regions.Fields)) {
			return false
		}
		risk := r.Regions.Fields[i].Vector[DimHTTPParamRisk]
		if risk < minHTTPValueRisk || (rank.Score < minHTTPValueRank && risk < .5) {
			continue
		}
		cues++
		fIdx := r.Regions.Fields[i].Index
		slot := &w.values.slots[rank.Slot]
		if uint(fIdx) < uint(len(w.views.fields)) && w.views.fields[fIdx].benignSerialized && isOnlySerializationOrPackerSlot(slot) {
			only = i
		} else {
			return false
		}
	}
	if cues == 0 {
		return false
	}
	if cues == 1 {
		w.confirmFieldEvidence(r, only, true)
		if r.Alert {
			return true
		}
	}
	r.Review = false
	r.Outcome = HTTPReviewPassed
	return true
}

// Both live paths have field-level verification from the current scan.
// Only inline inference needs the slot to project features on demand.
func (d *HTTPDetector) resolve(out *HTTPDetection, candidates []HTTPReviewCandidate, w *HTTPRegionWorkspace, inline bool) {
	out.Outcome = HTTPReviewProtected
	if len(candidates) == 0 {
		return
	}
	pass, protected := true, false
	for i := range candidates {
		a := &candidates[i]
		if !a.MayPass {
			pass = false
			protected = true
		}
		if !pass && !a.MayAlert {
			continue
		}
		var slot *httpValueSlot
		var region *HTTPRegion
		if w != nil {
			s := &w.values.slots[w.top.Finish()[a.Field].Slot]
			r := &out.Regions.Fields[a.Field]
			if !a.MayAlert && s.isVerifiedBenignSyntax(r) {
				continue
			}
			if inline {
				slot, region = s, r
			}
		}
		above, high, n := d.low.testField(a.Vector[:], &d.high, slot, region)
		out.ReviewTrees += n
		out.ReviewFields++
		if high && a.MayAlert {
			out.Alert, out.Review = true, false
			out.Outcome = HTTPReviewAlerted
			out.Attribution.Source = HTTPAlertReview
			if uint(a.Field) < uint(len(out.Regions.Fields)) {
				out.attribute(HTTPAlertReview, &out.Regions.Fields[a.Field])
			}
			return
		}
		if above {
			pass = false
		}
	}
	if pass {
		out.Review = false
		out.Outcome = HTTPReviewPassed
	} else if !protected {
		out.Outcome = HTTPReviewPending
	}
}
