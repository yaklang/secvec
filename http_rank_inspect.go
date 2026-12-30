//go:build minirehs_regions

package secvec

import (
	"math"
	"slices"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// HTTPRankGuard describes one inclusive upper bound on a prefix coordinate.
type HTTPRankGuard struct {
	Feature uint8
	Upper   float32
}

// HTTPRankBand describes a compiled density interval. A nil grid means
// that there is no secondary-axis lookup for that interval.
type HTTPRankBand struct {
	Through, Score float32
	Guards         []HTTPRankGuard
	NeedsSpectrum  bool
	Grid           *[3][3]float32
}

// HTTPRankLayout is an independent snapshot of a compiled region ranker.
// It is produced only on request, never on the request processing path.
type HTTPRankLayout struct {
	Trees           [][]RankNode
	Bands           []HTTPRankBand
	Deferred        []HTTPRankGuard
	ShallowBlocks   int
	ShallowCompiled bool
}

func rankGuardsSnapshot(src []httpRankGuard) []HTTPRankGuard {
	if src == nil {
		return nil
	}
	out := make([]HTTPRankGuard, len(src))
	for i, g := range src {
		out[i] = HTTPRankGuard{g.feature, g.upper}
	}
	return out
}

// Layout copies the model's decisions about partitioning and deferral.
// A nil Deferred means deferral could not be proven, while an empty
// non-nil slice means it is unconditional.
func (m *HTTPRegionRanker) Layout() HTTPRankLayout {
	if m == nil {
		return HTTPRankLayout{}
	}
	r := HTTPRankLayout{Trees: rankTreeSnapshot(&m.httpForest), Deferred: rankGuardsSnapshot(m.deferred), ShallowBlocks: len(m.shallow), ShallowCompiled: m.shallow != nil}
	if m.bands != nil {
		r.Bands = make([]HTTPRankBand, len(m.bands))
		for i, b := range m.bands {
			out := &r.Bands[i]
			out.Through, out.Score, out.NeedsSpectrum = b.through, b.probability, b.needsSpectrum
			out.Guards = rankGuardsSnapshot(b.guards)
			if b.grid != nil {
				cuts := b.grid.cuts
				out.Grid = &cuts
			}
		}
	}
	return r
}

// HTTPRankObservation is for offline comparisons of a complete vector.
// Only the band lookup simulates a pending spectrum. All other components
// require a complete prefix. Scores are ranker outputs, not confidence.
type HTTPRankObservation struct {
	Margin                      float64
	Score, FullScore, BandScore float32
	CanDefer, BandOK            bool
}

// InspectRank compares the scalar margin, full evaluation, and the optimized
// evaluation on the same prefix without changing the shared model.
func (m *HTTPRegionRanker) InspectRank(v []float32, pending bool) (HTTPRankObservation, bool) {
	if m == nil || len(m.trees) == 0 || len(v) < m.width {
		return HTTPRankObservation{}, false
	}
	band, ok := m.tryBandRank(v, pending)
	return HTTPRankObservation{Margin: m.margin(v), Score: m.probability(v), FullScore: m.fullProbability(v), BandScore: band, BandOK: ok, CanDefer: m.canDeferSpectrum(v)}, true
}

// RankPrefix returns the field selection priority. With full set it bypasses
// density shortcuts for comparison. An absent ranker uses the evidence alone.
// An undersized vector for a populated ranker is rejected.
func (m *HTTPRegionRanker) RankPrefix(v []float32, evidence float32, full bool) (float32, bool) {
	if m == nil {
		return evidence, true
	}
	if len(m.trees) == 0 {
		return m.rank(v, evidence), true
	}
	if len(v) < m.width {
		return 0, false
	}
	if full {
		return regionPriority(m.fullProbability(v), evidence), true
	}
	return m.rank(v, evidence), true
}

// HTTPRankEvidence projects the evidence term before model blending.
func (v *PVec2x) HTTPRankEvidence() float32 {
	if v == nil {
		return 0
	}
	return httpRegionScore(v, maxParamSlotAttack(v))
}

// HTTPThresholdPlan is the numerical part of a decision stage. It retains
// only immutable model data and projection instructions. It has no access
// to a request, decoder, worker, or detector policy.
type HTTPThresholdPlan struct {
	low, high httpTreeCut
	request   *HTTPFilter
	steps     []httpFeatureStep
	constant  bool
}

// HTTPThresholds pairs the ordinary and higher cuts for each model.
type HTTPThresholds struct {
	Request, Weak, Decision, High, Review *HTTPThresholdPlan
}

func newThresholdPlan(low, high httpTreeCut, request *HTTPFilter) *HTTPThresholdPlan {
	if low.forest == nil || high.forest == nil {
		return nil
	}
	p := &HTTPThresholdPlan{low: low, high: high, request: request, steps: low.fields}
	if request != nil {
		s := featureplan.Compile(low.forest.width, low.forest.trees, splitFeature)
		p.steps = poolSteps(s, low.firstPossibleExit(&high))
	}
	return p
}

// Thresholds snapshots the stage selection and compiles a sparse schedule
// for comparison even when the request model selected an eager projection.
func (f *HTTPFilter) Thresholds() HTTPThresholds {
	if f == nil {
		return HTTPThresholds{}
	}
	return HTTPThresholds{
		Request:  newThresholdPlan(f.request, f.highRequest, f),
		Weak:     newThresholdPlan(f.weak, f.weak, nil),
		Decision: newThresholdPlan(f.decision, f.high, nil),
		High:     newThresholdPlan(f.high, f.high, nil),
	}
}

// Thresholds includes the detector's final review model.
func (d *HTTPDetector) Thresholds() HTTPThresholds {
	if d == nil {
		return HTTPThresholds{}
	}
	r := d.filter.Thresholds()
	r.Review = newThresholdPlan(d.low, d.high, nil)
	return r
}

// Thresholds compiles a pair of diagnostic cuts. A request-width forest
// additionally supports dense or deferred request prefix proofs.
func (p *RankForestPlan) Thresholds(low, high float64, dense bool) *HTTPThresholdPlan {
	if p == nil || p.source == nil || !finiteRank(low) || !finiteRank(high) || high < low {
		return nil
	}
	a, b := makeHTTPTreeCut(p.source, low), makeHTTPTreeCut(p.source, high)
	a.levels = compileHTTPTreeBlocks(p.source.trees)
	var req *HTTPFilter
	if p.source.width == len(HTTPMultiVector{}) {
		req = &HTTPFilter{request: a, highRequest: b}
		req.pool.dense = dense
		req.prefix = req.compileRequestPrefix()
	}
	q := newThresholdPlan(a, b, req)
	q.constant = p.constant
	return q
}

// HTTPProjectionStep lists the additional dimensions projected at a block.
type HTTPProjectionStep struct {
	Before     int
	Dimensions []uint8
	Window     bool
	review     httpReviewGroups
}

// HTTPExitInterval describes conservative early exits before one tree.
type HTTPExitInterval struct{ Lower, Upper float64 }

// HTTPThresholdLayout is detached. Guards are absent if the request
// prefix cannot be proved from a fully materialized pool.
type HTTPThresholdLayout struct {
	Eager                       bool
	Forest                      RankForestSpec
	Low, High                   float64
	LowBounds, HighBounds       []HTTPExitInterval
	Levels, First, RequestFirst int
	HasPrefix                   bool
	Guards                      []HTTPPrefixGuard
	Steps                       []HTTPProjectionStep
}

// HTTPPrefixGuard preserves a comparison used to certify a request prefix.
type HTTPPrefixGuard struct {
	Feature uint8
	Cut     float32
	Left    bool
}

func exitIntervals(c httpTreeCut) []HTTPExitInterval {
	out := make([]HTTPExitInterval, len(c.bounds))
	for i, b := range c.bounds {
		out[i] = HTTPExitInterval{b.lower, b.upper}
	}
	return out
}

// Layout returns paths and cut bounds without sharing writable slices.
func (p *HTTPThresholdPlan) Layout() (r HTTPThresholdLayout) {
	if p == nil || p.low.forest == nil {
		return r
	}
	r.Eager = featureplan.Eager
	f := p.low.forest
	r.Forest = RankForestSpec{Width: f.width, Bias: f.bias, Trees: rankTreeSnapshot(f)}
	r.Low, r.High, r.Levels = p.low.cut, p.high.cut, len(p.low.levels)
	r.LowBounds, r.HighBounds = exitIntervals(p.low), exitIntervals(p.high)
	r.First = p.low.firstPossibleExit(&p.high)
	for _, s := range p.steps {
		r.Steps = append(r.Steps, HTTPProjectionStep{s.before, slices.Clone(s.dims), s.window, s.review})
	}
	if p.request != nil {
		r.RequestFirst = p.request.pool.first
		if a := p.request.prefix; a != nil {
			r.HasPrefix = true
			for _, g := range a.guards {
				r.Guards = append(r.Guards, HTTPPrefixGuard{g.feature, g.cut, g.left})
			}
		}
	}
	return r
}

// HTTPThresholdResult records a resumable prefix. Available is false for
// an undersized nonconstant input or an incompatible projection.
type HTTPThresholdResult struct {
	Hit, High, Available bool
	Trees                int
	Sum                  float64
}

func (p *HTTPThresholdPlan) accepts(v []float32) bool {
	return p != nil && p.low.forest != nil && (len(v) >= p.low.forest.width || p.constant)
}

// Prefix applies the numerical cut to an already projected vector.
// Scalar mode evaluates the same thresholds in ordinary tree order.
func (p *HTTPThresholdPlan) Prefix(v []float32, scalar bool) (r HTTPThresholdResult) {
	if !p.accepts(v) {
		return r
	}
	c, h := &p.low, &p.high
	if scalar {
		a, b := *c, *h
		a.levels = nil
		b.levels = nil
		c, h = &a, &b
	}
	r.Hit, r.High, r.Trees, r.Sum = c.testPrefix(v, h)
	r.Available = true
	return
}

// Margin returns the complete scalar reference, without early exits.
func (p *HTTPThresholdPlan) Margin(v []float32) float64 {
	if !p.accepts(v) {
		return math.NaN()
	}
	return p.low.forest.margin(v)
}

// Resume continues the ordered sum at a block boundary. The input and
// prefix must correspond to the same plan and feature values.
func (p *HTTPThresholdPlan) Resume(v []float32, r HTTPThresholdResult) float64 {
	if !p.accepts(v) || !r.Available || r.Trees < 0 || r.Trees > len(p.low.forest.trees) || r.Trees%8 != 0 && r.Trees != len(p.low.forest.trees) {
		return math.NaN()
	}
	return p.low.completeMargin(v, r.Trees, r.Sum)
}

// BlockMargins reports the cumulative margin after each depth-five block.
func (p *HTTPThresholdPlan) BlockMargins(v []float32) []float64 {
	if p == nil || p.low.forest == nil || len(v) < p.low.forest.width {
		return nil
	}
	out := make([]float64, len(p.low.levels))
	s := p.low.forest.bias
	for i := range p.low.levels {
		s = p.low.levels[i].Add5(s, v)
		out[i] = s
	}
	return out
}

// At compares a single cut with ordinary traversal. It does not replace
// the thresholds applied by the serving detector.
func (p *HTTPThresholdPlan) At(v []float32, cut float64) (hit bool, available bool) {
	if !p.accepts(v) || !finiteRank(cut) {
		return false, false
	}
	c := makeHTTPTreeCut(p.low.forest, cut)
	hit, _, _ = c.test(v, &c)
	return hit, true
}

// Matches reports whether all compiled request guards were satisfied.
func (p *HTTPThresholdPlan) Matches(v *HTTPMultiVector) bool {
	return p != nil && p.request != nil && p.request.prefix != nil && v != nil && p.request.prefix.matches(v)
}

// Request evaluates a complete vector using the serving prefix, or builds
// only the necessary pool dimensions from committed fields when sparse is
// true. No raw input is needed. Only sparse mode updates the report.
func (p *HTTPThresholdPlan) Request(v *HTTPMultiReport, sparse bool) (r HTTPThresholdResult) {
	if p == nil || p.request == nil || v == nil {
		return r
	}
	if sparse {
		r.Hit, r.High, r.Trees, r.Sum = p.low.testPooledPrefix(v.Vector[:], &p.high, v, p.steps)
	} else {
		r.Hit, r.High, r.Trees, r.Sum = p.request.testRequest(v, nil)
	}
	r.Available = true
	return
}

// ProjectStep materializes one requested pool group on a caller-owned report.
func (p *HTTPThresholdPlan) ProjectStep(v *HTTPMultiReport, i int) bool {
	if p == nil || p.request == nil || v == nil || i < 0 || i >= len(p.steps) {
		return false
	}
	p.steps[i].apply(v)
	return true
}

// ProjectPool computes all pooled features from the retained region vectors.
func (r *HTTPMultiReport) ProjectPool() {
	if r != nil {
		r.pool()
	}
}

// UpdatesReview reports which coordinates a group writes as a whole.
func (s HTTPProjectionStep) UpdatesReview(i int) bool {
	return i >= 0 && i < len(HTTPReviewVector{}) && s.review&reviewGroup(uint16(i)) != 0
}

// Single uses the lower threshold for both exits, as for an individual
// operating point of the field classifier.
func (p *HTTPThresholdPlan) Single() *HTTPThresholdPlan {
	if p == nil || p.low.forest == nil {
		return nil
	}
	q := *p
	q.high = q.low
	q.request = nil
	if p.request != nil {
		q.steps = nil
	}
	return &q
}

// HTTPValueProjection is a detached feature input for comparing deferred
// and complete value and review projections. It retains no scanner state.
type HTTPValueProjection struct {
	Vector                      HTTPValueVector
	Redirect, Bare, SQLEvidence bool
	counts                      httpValueCounts
}

// Capture stores only the sufficient statistics needed by later steps.
// The caller can reuse the statistics immediately after this call.
func (x *HTTPValueProjection) Capture(st *ragel.StreamStats, deferred bool) bool {
	if x == nil || st == nil || st.BytesTotal <= 0 {
		return false
	}
	x.counts = httpValueCounts{}
	if deferred {
		x.Vector.structure(st, &x.counts)
	} else {
		x.Vector.structure(st, nil)
	}
	return true
}

func (x *HTTPValueProjection) source() *httpValueSlot {
	return &httpValueSlot{vector: x.Vector, counts: x.counts, redirect: x.Redirect, bare: x.Bare, sqlEvidence: x.SQLEvidence}
}

// Review computes all review dimensions from a complete value projection.
func (x *HTTPValueProjection) Review(r *HTTPRegion) (v HTTPReviewVector) {
	if x != nil && r != nil {
		reviewAll.put(v[:], x.source(), r)
	}
	return
}

// ProjectValue runs the demand schedule on an existing projection. It can
// resume the remaining feature groups for a downstream consumer. The prefix
// always describes the original early exit, before completion.
func (p *HTTPThresholdPlan) ProjectValue(v *HTTPReviewVector, x *HTTPValueProjection, field *HTTPRegion, complete bool) (out HTTPThresholdResult) {
	if p == nil || p.request != nil || p.low.forest == nil || x == nil || v == nil || p.low.forest.width > len(v) {
		return
	}
	for _, s := range p.steps {
		if s.review != 0 && field == nil {
			return
		}
	}
	source := httpFeatureSource{slot: x.source(), region: field}
	out.Hit, out.High, out.Trees, out.Sum = p.low.testProjectedPrefix(v[:], &p.high, p.steps, source)
	out.Available = true
	if complete {
		for i := range p.steps {
			if p.steps[i].before >= out.Trees {
				p.steps[i].project(v[:], source)
			}
		}
	}
	return
}

// HTTPPeakSelection is a caller-defined set of independent HTTP peaks.
// A nil selection requests the full projection.
type HTTPPeakSelection struct{ peaks *httpPeakPlan }

// SelectHTTPPeaks compiles the requested peak coordinates.
func SelectHTTPPeaks(dims []int) *HTTPPeakSelection {
	mask := featureplan.New(len(HTTPMultiVector{}))
	for _, d := range dims {
		if d >= 60 && d < 88 {
			mask.Set(d)
		}
	}
	return &HTTPPeakSelection{planHTTPPeaks(mask)}
}

// Observe projects one retained field with explicit risk and evidence.
func (p *HTTPPeakSelection) Observe(g *HTTPGlobalVector, v *PVec2x, loc ParamLocation, risk, evidence float32, w ragel.SyntaxWindow) {
	if p == nil {
		g.observe(v, loc, risk, evidence, w)
		return
	}
	g.observeSelected(v, loc, risk, evidence, w, p.peaks)
}

// HTTPDispatchView is a committed spelling's extent and byte-presence mask.
type HTTPDispatchView struct {
	Mask      [4]uint64
	Bytes     int
	Transform ragel.GrammarStatus
}

// HTTPDispatchField identifies a framing projection on the current cursor.
// Check Role and the original interval before comparing either profile.
type HTTPDispatchField struct {
	Role             ragel.Role
	RawStart, RawEnd int
	Raw, Derived     HTTPDispatchView
}

func dispatchField(f *ragel.FieldFacts) HTTPDispatchField {
	if f == nil {
		return HTTPDispatchField{}
	}
	return HTTPDispatchField{
		Role: f.Role, RawStart: f.RawStart, RawEnd: f.RawEnd,
		Raw:     HTTPDispatchView{Mask: f.Raw.Mask, Bytes: f.Raw.Bytes, Transform: f.Raw.Transform},
		Derived: HTTPDispatchView{Mask: f.Derived.Mask, Bytes: f.Derived.Bytes, Transform: f.Derived.Transform},
	}
}

// HTTPDispatch describes one region delivery. Available profiles are
// sampled before the consumer runs. The two cursors may describe different
// slots. They are included to audit provenance, never to infer a match.
type HTTPDispatch struct {
	Origin             ragel.FieldOrigin
	Form, List         HTTPDispatchField
	Before, After      ragel.RegionActivity
	Raw, Decoded       ragel.ViewProfile
	HasRaw, HasDecoded bool
}

// ObserveDispatch runs a read-only observer after each region delivery.
// Install it between requests, and use nil to detach. Drop the borrowed
// identity before reusing the input. Do not reenter the workspace.
// Detached results bypass this path and appear in ProjectionStats.
func (w *HTTPRegionWorkspace) ObserveDispatch(fn func(HTTPDispatch)) {
	if fn == nil {
		w.dispatchFn = nil
		return
	}
	w.dispatchFn = func(out ragel.RegionOutput) {
		_, form := w.frame.batch.formProjection.Fields()
		_, list := w.frame.batch.listProjection.Fields()
		x := HTTPDispatch{Origin: out.Meta().Origin, Form: dispatchField(form), List: dispatchField(list), Before: out.Facts().Activity()}
		x.Raw, x.HasRaw = out.Facts().Profile(ragel.TrackRaw)
		x.Decoded, x.HasDecoded = out.Facts().Profile(ragel.TrackDecoded)
		w.dispatchRegionOutput(out)
		x.After = out.Facts().Activity()
		fn(x)
	}
}

// Replica returns an independent tree layout for a joint ranker member.
// The weak threshold is the origin of that member's support margin.
func (m *HTTPJointRankModel) Replica(i int) (RankForestSpec, float64, bool) {
	if m == nil || i < 0 || i >= len(m.forests) {
		return RankForestSpec{}, 0, false
	}
	f := m.forests[i]
	return RankForestSpec{Width: f.width, Bias: f.bias, Trees: rankTreeSnapshot(f)}, f.weak, true
}

// Support projects an already assembled vector without reducing it to a
// verdict. False distinguishes a missing ensemble from a zero margin.
func (m *HTTPJointRankModel) Support(x *HTTPJointVector) (float64, bool) {
	if m == nil || x == nil || len(m.forests) == 0 {
		return 0, false
	}
	return m.support(x), true
}

// Project evaluates the effect of the joint ranking on a detached native
// request result. The caller must supply the original request score. The
// second result includes Applied. False rejects a non-native input.
func (q HTTPJointRanking) Project(r DetectionResult, bound bool) (DetectionResult, HTTPJointRanking, bool) {
	if r.RiskSource != HTTPRequestRisk {
		return r, q, false
	}
	r.summarize()
	q.Applied = false
	q.combine(&r, bound)
	return r, q, true
}

// HTTPReviewSignals keeps independent track evidence separate from the
// pooled coordinates. MayAlert alone does not issue a verdict.
type HTTPReviewSignals struct {
	Vector                                HTTPValueVector
	Command, Binary, Subshell, Expression bool
}

func (s *HTTPReviewSignals) MayAlert() bool {
	if s == nil {
		return false
	}
	slot := httpValueSlot{vector: s.Vector, tracks: httpReviewTracks{command: s.Command, binary: s.Binary, subshell: s.Subshell, expression: s.Expression}}
	return slot.reviewMayAlert()
}

// HTTPReviewObservation describes the outcome of an offline candidate replay.
type HTTPReviewObservation struct {
	Outcome       HTTPReviewOutcome
	Review, Alert bool
}

// ReplayReview projects an existing candidate list through a review head.
// A nil workspace disables verification, as for detached feature vectors.
// Otherwise r and the field indices must belong to its current observation.
// The output cannot be used as a production detection result.
func (p *HTTPThresholdPlan) ReplayReview(r HTTPFilterResult, candidates []HTTPReviewCandidate, w *HTTPRegionWorkspace) (HTTPReviewObservation, bool) {
	if p == nil || p.low.forest == nil || p.high.forest == nil || p.low.forest.width != len(HTTPReviewVector{}) || p.high.forest.width != len(HTTPReviewVector{}) {
		return HTTPReviewObservation{}, false
	}
	if w != nil {
		fields := r.Regions.Fields
		if len(fields) == 0 || len(fields) != len(w.out) || &fields[0] != &w.out[0] {
			return HTTPReviewObservation{}, false
		}
		ranks := w.top.Finish()
		for i := range candidates {
			j := candidates[i].Field
			if uint(j) >= uint(len(fields)) || uint(j) >= uint(len(ranks)) || uint(ranks[j].Slot) >= uint(len(w.values.slots)) {
				return HTTPReviewObservation{}, false
			}
		}
	}
	d := HTTPDetector{low: p.low, high: p.high}
	result := HTTPDetection{HTTPFilterResult: r}
	d.resolve(&result, candidates, w, false)
	return HTTPReviewObservation{Outcome: result.Outcome, Review: result.Review, Alert: result.Alert}, true
}
