//go:build minirehs_regions

package secvec

import (
	"bytes"
	"errors"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// HTTPRegionConfig controls request-only field selection. Limits apply
// to the number and total payload bytes of the framed fields (N). Selection
// controls how many to materialize and optionally score (K). Zero budgets
// are unbounded. Supply finite limits when processing untrusted input.
type HTTPRegionConfig struct {
	// Refocus enables the legacy second scan of a localized portion of
	// certain long fields. Leave false for strict one-pass payload scanning.
	Refocus   bool
	Limits    ragel.RegionLimits
	Selection ragel.RegionSelection
	Ranker    *HTTPRegionRanker // nil preserves the original evidence ordering
	Model     *HTTPParamModel   // nil requests vectors only
}

// HTTPRegion identifies a field by its ordinal among accepted fields, so
// duplicate keys do not alias. Rank is a selection score, not a probability.
type HTTPRegion struct {
	// Identifier marks a separately embedded type-like name. Its
	// primitives are evidence about a key, not its accompanying value.
	Identifier bool
	Index      int
	Location   ParamLocation
	Name       string
	Rank       float32
	Window     ragel.SyntaxWindow // populated by multi-vector extraction
	Vector     HTTPParamVector
	Prediction HTTPParamPrediction
}

// HTTPRegionReport contains ranked fields. Inline screening ranks the
// original values first and spends remaining K capacity on supplementary
// type-like names, ordered by score within each group. Nonzero MinK
// reserves one representative name within the remaining capacity. All
// further names must satisfy ExpandAt. MaxK is shared by both groups.
// Stats counts framing omissions
// separately from Deselected. Use a non-nil model for predictions. Handle
// incomplete coverage separately when deriving a request verdict.
type HTTPRegionReport struct {
	// Refocused counts extra, localized scans outside Stats.PayloadBatches.
	Refocused     int
	Fields        []HTTPRegion
	Stats         HTTPScanStats
	Deselected    int
	MaxDeselected float32
	// SelectionCapped means at least one field meeting ExpandAt was lost
	// to MaxK. With a fixed K this is true whenever a field was dropped.
	SelectionCapped bool
	// Maximum selection score across all scanned fields per location,
	// ordered path, query, body, header, cookie.
	LocationMax [5]float32
}

// CoverageIssues includes both framing/scanning omissions and top-K
// saturation. A zero mask means no known gap under the selected policy.
func (r *HTTPRegionReport) CoverageIssues() HTTPScanIssue {
	issues := r.Stats.Issues
	if r.SelectionCapped {
		issues |= HTTPSelectionLimit
	}
	return issues
}

// VerifiedBusinessRead requires complete scan coverage and enough capacity
// for every eligible field under the configured selection policy.
func (r *HTTPRegionReport) VerifiedBusinessRead() bool {
	return !r.SelectionCapped && r.Stats.VerifiedBusinessRead()
}

// HTTPRegionWorkspace is single-owner reusable storage. Keep one per worker.
// Framing metadata and peer statistics scale with N. The scanner uses at most
// eight independent lanes and the dense feature buffers scale with K.
// Do not copy a workspace after first use.
type HTTPRegionWorkspace struct {
	families, familyScratch       *familyTrace
	semantic                      *httpSemanticState
	business                      *httpBusinessCapture
	audit                         httpFeatureAudit
	content                       httpContentSlots
	sampling                      edgeSampling
	headers                       *headerProjectionCache
	repeats                       *httpRepeatCache
	neutral                       *valueMemo
	byteBudget                    HTTPByteBudget
	bulkSlots                     chan struct{}
	framing                       HTTPFramingOptions
	identifiers                   identifierSelection
	frame                         httpFlowScratch
	context                       httpContextState
	values                        httpValueScratch
	review                        []HTTPReviewCandidate
	trace                         []HTTPFieldTrace
	wireTrace                     *httpWireTrace
	resultTrace                   httpWireTrace
	resultSpans                   []HTTPFieldSpan
	foldedTrace                   map[int]HTTPFieldSpan // optional whole-field windows for offline diagnostics
	structure                     *httpStructures
	probe                         *httpSelectionProbe
	proofPlan                     func(int) (ragel.SyntaxOptions, ragel.TokenReducer)
	collectGlobal, collectWindows bool
	omitKeySketch                 bool
	legacyJSONStrings             bool
	global                        HTTPGlobalVector
	windows                       []ragel.SyntaxWindow
	ranker                        *HTTPRegionRanker
	refocus, delaySpectrum        bool
	delayKeys                     bool
	deferRawSketch                bool
	batchStart                    int // first field that may still be pending in a scanner lane
	refocused                     int
	groupPeak                     int
	short                         httpShortGroups
	mediumGroups                  []httpGroupRow
	largeGroups                   []httpGroupRow
	budget                        httpRegionBudget
	views                         httpParamViews
	totals                        httpFieldTotals
	scanner                       *ragel.RegionScanner
	visit                         ragel.RegionVisitor
	engine                        *payloadRulesEngine
	embed                         embedWorkspace
	top                           ragel.RegionTopK
	prefixes                      [][88]float32
	late                          []retainedSpectrum
	out                           []HTTPRegion
	peak                          [5]float32
}

// SetLegacyJSONStrings reproduces the earlier screening projections in
// which escaped quotes inside a stringified object did not start inline
// decoding. Use it to compare a frozen model to its original inputs.
// By default ScreenInto and DetectInto decode these records from their
// first quote. Standalone embedding APIs never depend on this setting.
func (w *HTTPRegionWorkspace) SetLegacyJSONStrings(legacy bool) {
	w.legacyJSONStrings = legacy
}

// SetFramingOptions selects the HTTP/1 input contract for screening
// on this worker. Set it consistently during profiling and detection.
// It does not change the legacy embedding or standalone payload APIs.
func (w *HTTPRegionWorkspace) SetFramingOptions(o HTTPFramingOptions) {
	w.framing = o
}

// HTTPByteBudget partitions the configured screening limits. It never
// increases an HTTPMultiConfig limit. The zero value uses uniform limits.
type HTTPByteBudget struct {
	// Reserve the part above StandardBytes for plain bodies and multipart
	// uploads that fit in their entirety. Transfer, content, charset and
	// MIME decoders still use the lower budget.
	StandardBytes int
	// Allow untransformed JSON and form bodies to share the reserve
	// across fields. Each field is still limited to StandardBytes.
	// Requires a positive StandardBytes. Field count and K are unchanged.
	RecordReserve bool
}

// SetByteBudget configures screening once per worker. The reservation
// ceiling is the lesser of MaxDecodeBytes and the aggregate payload cap.
func (w *HTTPRegionWorkspace) SetByteBudget(b HTTPByteBudget) error {
	if w == nil || b.StandardBytes < 0 {
		return errors.New("secvec: HTTP workspace and nonnegative standard byte limit required")
	}
	if b.RecordReserve && b.StandardBytes == 0 {
		return errors.New("secvec: record reserve requires a positive standard byte limit")
	}
	w.byteBudget = b
	return nil
}

// SetStandardByteLimit reserves bytes above n for plain bodies and uploads
// only. Zero restores uniform limits.
func (w *HTTPRegionWorkspace) SetStandardByteLimit(n int) error {
	return w.SetByteBudget(HTTPByteBudget{StandardBytes: n})
}

// Close releases scanner resources and drops retained buffer capacity.
func (w *HTTPRegionWorkspace) Close() error {
	var err error
	if w.scanner != nil {
		err = w.scanner.Close()
	}
	if sc := w.frame.request.scratch; sc != nil {
		err = errors.Join(err, sc.Close())
	}
	if sc := w.frame.batch.wire.scratch; sc != nil {
		err = errors.Join(err, sc.Close())
	}
	if reuseHTTPValues && w.repeats != nil {
		for i := range w.repeats.slots {
			if sc := w.repeats.slots[i].sc; sc != nil {
				err = errors.Join(err, sc.Close())
			}
		}
	}
	*w = HTTPRegionWorkspace{}
	return err
}

// SelectHTTPRegionsInto extracts request fields and ranks them in one
// payload scan per nontrivial field. The HTTP parser supplies boundaries.
// Simple scalars take the existing fast paths. Long and fenced fields are
// scanned as one region. Only Refocus can rescan a local window. Unlike
// DissectHTTPParamsInto, this path uses caller budgets instead of the
// legacy per-location overflow heuristics.
//
// Results borrow rawReq and workspace storage. Do not change rawReq while
// using the result. The next call or Close invalidates the report.
// Fields are in descending rank, then ascending Index.
func SelectHTTPRegionsInto(rawReq []byte, cfg HTTPRegionConfig, w *HTTPRegionWorkspace) (HTTPRegionReport, error) {
	return selectHTTPRegionsInto(rawReq, cfg, w, false, false)
}

func selectHTTPRegionsInto(rawReq []byte, cfg HTTPRegionConfig, w *HTTPRegionWorkspace, global, windows bool) (HTTPRegionReport, error) {
	if w == nil {
		return HTTPRegionReport{}, errors.New("secvec: HTTP region workspace required")
	}
	if cfg.Limits.MaxRegions < 0 || cfg.Limits.MaxBytes < 0 {
		return HTTPRegionReport{}, errors.New("secvec: negative HTTP region limit")
	}
	if err := w.top.Reset(cfg.Selection); err != nil {
		return HTTPRegionReport{}, err
	}
	if global && w.probe != nil {
		if err := w.probe.begin(windows); err != nil {
			return HTTPRegionReport{}, err
		}
	}
	if w.scanner == nil {
		w.engine = getRulesEngine()
		scanner, err := w.engine.prog.NewRegionScanner()
		if err != nil {
			return HTTPRegionReport{}, err
		}
		w.scanner = scanner
		w.visit = w.consume
		if w.structure != nil {
			if err := w.scanner.SetTokenPlan(w.structurePlan); err != nil {
				return HTTPRegionReport{}, err
			}
		}
	}
	clear(w.out)
	if len(w.sampling.out) > 0 {
		clear(w.sampling.out)
		w.sampling.out = w.sampling.out[:0]
	}
	w.out = w.out[:0]
	w.prefixes = w.prefixes[:0]
	w.late = w.late[:0]
	w.windows = w.windows[:0]
	w.values.slots = w.values.slots[:0]
	w.content.values = w.content.values[:0]
	w.content.names = w.content.names[:0]
	w.values.out = w.values.out[:0]
	w.collectGlobal, w.collectWindows = global, windows
	if global {
		w.global = HTTPGlobalVector{}
	}
	w.views.fields = w.views.fields[:0]
	w.totals = httpFieldTotals{}
	w.peak = [5]float32{}
	w.ranker = cfg.Ranker
	w.refocus, w.refocused = cfg.Refocus, 0
	w.budget = httpRegionBudget{
		// Only HTTP semantic ranking consumes the JSON segment alphabet.
		jsonBoundariesOnly: w.semantic == nil,
		framing:            w.framing,
		positions:          w.trace != nil || w.wireTrace != nil,
		checkEnvelope:      w.values.shadowing || w.wireTrace != nil && w.wireTrace.checkEnvelope,
		screen:             w.context.screen, maxFields: cfg.Limits.MaxRegions, maxBytes: cfg.Limits.MaxBytes,
		decodeBytes: w.context.decodeBytes, contentDecoded: w.context.contentDecoded,
	}
	if w.business != nil && w.business.active {
		w.budget.business = &w.business.variables
	}
	if w.context.screen && w.context.profile != nil && len(w.context.profile.published) > 0 {
		w.budget.publishedBytes = -1
	}
	if standard := w.byteBudget.StandardBytes; w.context.screen && standard > 0 {
		b := &w.budget
		b.recordReserve = w.byteBudget.RecordReserve
		b.bulkSlots = w.bulkSlots
		b.bulkLimit = b.decodeBytes
		if b.maxBytes > 0 {
			b.bulkLimit = min(b.bulkLimit, b.maxBytes)
			b.maxBytes = min(b.maxBytes, standard)
		} else {
			b.maxBytes = standard
		}
		b.decodeBytes = min(b.decodeBytes, standard)
	}
	b := &w.frame.batch
	b.regions, b.views = &w.budget, &w.views
	w.budget.fold.enabled = w.context.screen || w.wireTrace == &w.resultTrace
	if t := w.wireTrace; t != nil && t.body.HTTPSourceMap != nil {
		w.budget.source = &t.body
	}
	defer w.releaseInput()

	var fd FlowDissection
	// A string view keeps large requests from allocating a separate string per
	// value. Like the returned names, this is only borrowed from the input.
	rawString := unsafe.String(unsafe.SliceData(rawReq), len(rawReq))
	dissectHTTP(rawReq, nil, FlowMeta{}, rawString, &fd, &w.frame, nil, true)
	if w.context.active {
		w.context.begin(&fd, b)
		if w.context.screen && (fd.Method == "GET" && !w.context.retrieve || fd.Method == "POST" || fd.Method == "PUT") {
			w.context.settings = settingSlots(b)
		}
	}
	if w.budget.business != nil {
		w.business.method(fd.Method)
	}
	names := len(b.identifiers) > 0 || w.budget.inlineName
	if names {
		// Retain one representative key if the caller requests a
		// minimum and the primary selection leaves room. Further
		// names have to qualify for expansion independently.
		selection := cfg.Selection
		selection.MinK = min(1, selection.MinK)
		w.identifiers.reset(selection)
		b.flushIdentifiers()
	}
	// A large envelope can contain only small values. Count contention
	// as a coverage gap only if the standard scan actually omitted bytes.
	if w.budget.bulkBusy && b.stats.Issues&HTTPPayloadLimit != 0 {
		b.stats.mark(HTTPBulkBusy)
	}
	n := len(b.slots)
	if w.structure != nil {
		w.structure.begin(n, fd.ContentType)
	}
	if w.trace != nil || w.wireTrace != nil {
		w.initTrace(n)
	}
	w.prepareGroups(b.slots)
	// The global vector uses independent window and mean statistics in
	// these coordinates. Audits, selection probes and sampling can
	// retain rejected candidates, so they always receive a full prefix.
	w.delaySpectrum = !featureplan.Eager && n > cfg.Selection.MinK && !w.refocus && w.probe == nil &&
		w.audit.contentMin() == 0 && w.sampling.active == 0 &&
		(w.semantic == nil || w.semantic.values == nil)
	// Keys are useful only when enough fields can be dropped. This
	// controls extra work and storage, never heap capacity or eligibility.
	// A few long fields can justify the same deferral as many short
	// ones. Use the admitted byte count from framing, not a second walk.
	w.delayKeys = w.delaySpectrum && (n >= 16 || w.budget.used > n*128) && cfg.Selection.MinK < n/2 &&
		(cfg.Selection.ExpandAt > 0 || cfg.Selection.MaxK > 0 && cfg.Selection.MaxK < n)
	if err := w.scan(); err != nil {
		clear(w.late)
		return HTTPRegionReport{}, err
	}
	w.observeBindingConflict(b)
	w.observeUploadContext(&fd, b)
	// The framer may need the final sibling to establish a relationship.
	// Commit it only after admission, preserving stronger field evidence.
	if p := w.budget.members; p.proof.family != "" && w.context.screen && w.context.evidence.Kind == 0 &&
		!w.context.telemetry.active && !w.context.securityReport.active && uint(p.slot) < uint(len(w.views.fields)) {
		m := &w.views.fields[p.slot]
		if (m.container == httpJSON && m.semanticValue() && m.invalidEscapes == 0) ||
			p.proof.family == ClassJSONParser || p.proof.family == ClassFileUpload || p.proof.family == ClassCodeWebShell ||
			p.proof.family == ClassHPP || p.proof.family == ClassHTTPSmuggling || p.proof.family == ClassAuthTamper {
			tr := ragel.TrackRaw
			if p.decoded {
				tr = ragel.TrackDecoded
			}
			w.recordFieldProof(p.slot, LocBody, p.proof.behavior(), tr)
		}
	}
	if fb := &b.wireIntegrity; fb.fallbackKind != wireAlertNone && w.context.screen && w.context.evidence.Kind == 0 &&
		!w.context.telemetry.active && !w.context.securityReport.active && uint(fb.fallbackSlot) < uint(len(b.slots)) {
		kind := HTTPBehaviorSmuggling
		if fb.fallbackKind == wireAlertHPP {
			kind = HTTPBehaviorHPP
		} else if fb.fallbackKind == wireAlertTrustHeader {
			kind = HTTPBehaviorTrustHeaderPoison
		}
		w.recordFieldProof(fb.fallbackSlot, b.slots[fb.fallbackSlot].loc, kind, ragel.TrackRaw)
	}
	if c := &w.context; c.evidence.Kind == 0 && c.fieldHint.Kind != 0 {
		c.evidence = c.fieldHint
		c.evidenceTier = httpBehaviorTier(c.fieldHint.Kind, HTTPBasisUnknown)
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
	}
	ranks := w.top.Finish()
	discarded, highest := w.top.Discarded()
	var nameRanks []ragel.RegionRank
	if names {
		nameRanks = w.identifiers.finish(len(ranks), cfg.Selection.MaxK, &discarded, &highest)
	}
	selected := len(ranks) + len(nameRanks)
	if w.structure != nil && w.semantic == nil {
		w.structure.finish(ranks, nameRanks)
	}
	if cap(w.out) < selected {
		w.out = make([]HTTPRegion, selected)
	} else {
		w.out = w.out[:selected]
	}
	values := n - w.totals.identifiers
	count := httpFieldCount(values)
	// The pooled schema stops at 120. Only detached observations can
	// omit the final eight coordinates. All APIs exposing region vectors
	// (including scored shadow calls) must materialize the entire sketch.
	var sketch httpTokenSketch
	var route *httpTokenSketch
	if !w.omitKeySketch || cfg.Model != nil || w.sampling.active > 0 || w.probe != nil {
		route = &sketch
		route.addPrefixStr("R:", fd.EndpointTemplate)
	}
	for j, r := range ranks {
		i := r.Index
		f := &b.slots[i]
		out := &w.out[j]
		if windows {
			out.Window = w.windows[r.Slot]
		}
		out.Identifier = w.views.fields[i].identifier
		out.Index, out.Name, out.Location, out.Rank = i, f.name, f.loc, r.Score
		if r.Slot < len(w.late) && w.late[r.Slot].n != 0 {
			w.late[r.Slot].finish(&w.prefixes[r.Slot])
		}
		w.totals.finishPrefix(&w.views, i, f, &w.prefixes[r.Slot], &w.budget.block, b, route, count, &out.Vector)
		if cfg.Model != nil {
			out.Prediction = cfg.Model.Predict(&out.Vector)
		}
	}
	for j, r := range nameRanks {
		i := r.Index
		f := &b.slots[i]
		slot := &w.identifiers.fields[r.Slot]
		out := &w.out[len(ranks)+j]
		out.Index, out.Name, out.Location, out.Rank = i, f.name, f.loc, r.Score
		out.Identifier, out.Window = true, slot.window
		w.totals.finishPrefix(&w.views, i, f, &slot.prefix, &w.budget.block, b, route, count, &out.Vector)
	}
	if w.sampling.active > 0 {
		w.sampling.finish(w, route, count)
	}
	if global {
		w.global.finish(w, values, count)
		if w.probe != nil {
			w.probe.finish(w, route, count)
		}
	}
	return HTTPRegionReport{
		Fields: w.out, Stats: b.stats, Refocused: w.refocused,
		Deselected: discarded, MaxDeselected: highest, LocationMax: w.peak,
		SelectionCapped: discarded > 0 && highest >= cfg.Selection.ExpandAt,
	}, nil
}

func (w *HTTPRegionWorkspace) prepareGroups(slots []httpParamRef) {
	n := len(slots)
	// Avoid keeping peak storage for a subsequent sequence of small requests.
	if w.groupPeak > 4096 && n < w.groupPeak/8 {
		w.largeGroups = nil
		w.views.groups = nil
		w.groupPeak = 0
	}
	switch {
	case n <= len(w.short.entries):
		w.views.short = &w.short
		w.short.refs = slots
	case n <= 1024:
		w.views.index.begin(slots, &w.mediumGroups)
	case uint64(n) <= 1<<32-1:
		w.groupPeak = max(w.groupPeak, n)
		w.views.index.begin(slots, &w.largeGroups)
	default:
		// Preserve unlimited region counts beyond the compact index.
		if w.views.groups == nil {
			w.views.groups = make(map[httpGroup]httpGroupStats)
		}
	}
}

func (w *HTTPRegionWorkspace) releaseInput() {
	if r := &w.budget; r.bulkHeld {
		<-r.bulkSlots
		r.bulkHeld = false
	}
	w.budget.source = nil
	w.budget.fold = httpFoldTrace{}
	w.budget.timingHost = nil
	b := &w.frame.batch
	clear(b.rawSlices)
	clear(b.sliceStack[:])
	clear(b.slots)
	b.slots = b.slots[:0]
	b.rawSlices = b.rawSlices[:0]
	if w.views.short != nil {
		w.short.refs = nil
		clear(w.short.first[:])
		w.views.short = nil
	} else {
		clear(w.views.index.rows)
		w.views.index.refs, w.views.index.rows = nil, nil
		clear(w.views.groups)
	}
	w.embed.sc = nil
}

const httpRegionDecodeLimit = 8192
const defaultHTTPScreenDecodeBytes = 128 << 10

func (w *HTTPRegionWorkspace) decodeLimit() int {
	if w.context.screen {
		return max(w.budget.decodeBytes, w.budget.bulkField)
	}
	return httpRegionDecodeLimit
}

func (w *HTTPRegionWorkspace) scan() error {
	b := &w.frame.batch
	e := w.engine
	if (w.budget.dotQuote || w.budget.arguments) && w.structure == nil {
		if w.proofPlan == nil {
			w.proofPlan = w.structurePlan
		}
		// Keep the literal cookie view. A nested event record also
		// needs the canonical track alongside its declared field view.
		var err error
		// The private field reducers use only their token and registers.
		// A full-track proof still needs the ordinary observer on each view.
		if w.budget.fullTrackProof {
			err = w.scanner.SetTokenPlan(w.proofPlan)
		} else if local, ok := any(w.scanner).(interface {
			SetLocalFieldTokenPlan(func(int) (ragel.SyntaxOptions, ragel.TokenReducer)) error
		}); ok {
			err = local.SetLocalFieldTokenPlan(w.proofPlan)
		} else {
			err = w.scanner.SetFieldTokenPlan(w.proofPlan)
		}
		if err != nil {
			return err
		}
		defer w.scanner.SetSyntaxPlan(nil)
	}
	opts := ragel.StreamOptions{
		ContentMinBytes:       w.audit.contentMin(),
		CollectChainPositions: w.context.screen,
		CompactLargeOffsets:   w.budget.bulkField > 0,
		EnableSyntaxWindow:    w.collectWindows,
		EnableInlineDecode:    true, MaxDecodeBytes: w.decodeLimit(), EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true,
		EnableSketch12: true, EnableMorpheme: true, SkipLegacyMaterialize: true,
		SkipSubMachines: (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog),
	}
	// The shared budget was applied during framing, before growing storage.
	if w.content.mode == ContentDetailed {
		opts.ContentMinBytes = 1
	}
	// A header-cache miss needs a complete prefix only for its own
	// lane. Other observers can retain any candidate before ranking.
	w.deferRawSketch = w.delayKeys && w.semantic == nil && w.structure == nil &&
		w.content.mode == ContentOff && !reuseHTTPValues
	if !w.deferRawSketch {
		opts.SkipSubMachines |= uint64(1) << e.subs.regionGrams
	}
	if err := w.scanner.Begin(0, opts, ragel.RegionLimits{}, w.visit); err != nil {
		return err
	}
	cache := w.headers.begin(w)
	w.batchStart = 0
	readOnly := !featureplan.Eager && w.structure == nil && w.semantic == nil && !w.refocus &&
		w.audit.contentMin() == 0 && w.content.mode == ContentOff && w.sampling.active == 0 && w.probe == nil
	reuse := readOnly && !w.budget.arguments && !w.budget.dotQuote
	// Only one value cache is active. The two-scratch variant takes
	// precedence when built with both tags. A profile or a specialized
	// report may inspect decoder state even for zero-risk values.
	var memo *valueMemo
	if reuseNeutralValues && reuse && !reuseHTTPValues && w.context.screen && w.values.filtering && w.collectWindows &&
		w.context.profile == nil && w.context.builder == nil && !w.context.telemetry.active && !w.context.securityReport.active &&
		len(b.rawSlices) >= 48 {
		if w.neutral == nil {
			w.neutral = new(valueMemo)
		}
		memo = w.neutral
		defer memo.reset()
	}
	var repeats httpRepeatPlan
	probeValues := reuseHTTPValues && reuse && len(b.rawSlices) >= 48
	if probeValues {
		defer w.clearHTTPRepeats()
	}
	// The frame owns the bytes through Finish. Share only the completed
	// payload scan. Every field still goes through consume with its own
	// name, position, context, ranking and evidence. Older scanners and
	// observers that can alter a lane keep independent scans.
	if readOnly && !reuseNeutralValues && !reuseHTTPValues && w.headers == nil {
		adjacent, recurring := regionReuseHints(b.rawSlices)
		if recurring {
			if s, ok := any(w.scanner).(interface{ ReuseUnobservedRegions() bool }); ok {
				s.ReuseUnobservedRegions()
			} else if s, ok := any(w.scanner).(interface{ ReuseEqualRegions() bool }); ok && reuse {
				s.ReuseEqualRegions()
			}
		}
		// A business binding can request a reducer by name. Otherwise
		// sameValueMode can exclude each private grammar before folding
		// a run, even when another field in the request needs one.
		if adjacent && w.budget.business == nil {
			reuse = true
		}
	}
	var keys rollingGramKeys
	// Scalar projection owns a payload prefix. A queued value goes to
	// consume with a different vector and never uses this scratch.
	var v PVec2x
	var prior []byte
	var first, queued int
	var compacted bool
	b.stats.BatchedFields, b.stats.PayloadBatches = 0, 0
	for i := 0; i < len(b.rawSlices); i++ {
		raw := b.rawSlices[i]
		var projection pendingSpectrum
		var pending *pendingSpectrum
		if w.delaySpectrum {
			pending = &projection
			if w.delayKeys && len(raw) >= 5 && len(raw) <= maxPendingDecimal {
				projection.grams = keys[:]
			}
		}
		decimal := false
		switch {
		case len(raw) == 0:
			// Empty field has a zero payload prefix.
		case len(raw) <= 4 && projectDecimal(raw, &v):
			decimal = true
		case projection.grams != nil && raw[0]-'0' <= 9 && collectDecimalKeys(raw, &v, pending):
			decimal = true
		case len(raw) <= maxPendingDecimal && isStrictCleanNumericScalar(raw):
			decimal = raw[0] >= '0' && raw[0] <= '9'
			projectScalarCandidate(raw, cleanNumber, &v, pending)
		case len(raw) <= maxPendingScalar && isStrictCleanUUIDOrHex(raw):
			// Keep the decimal gate separate. Longer digit strings can
			// qualify only under the original UUID and hex rules.
			if w.delayKeys {
				projection.grams = keys[:]
			}
			projectScalarCandidate(raw, cleanHex, &v, pending)
		case len(raw) <= 23 && isStrictCleanAlphaIdent(raw, e):
			projectScalarCandidate(raw, cleanIdent, &v, pending)
		default:
			var err error
			queued++
			// Empty values and scalars never reach the scanner. Reject
			// different final bytes cheaply, then verify the full bytes and mode.
			if reuse && len(raw) == len(prior) && prior[len(raw)-1] == raw[len(raw)-1] &&
				bytes.Equal(prior, raw) && w.shareLane(first, i) {
				// Keep the logical batch boundary: a fast scalar may run
				// before pending visitors, but never before a committed batch.
				// Empty placeholder lanes would still initialize a full scratch.
				compacted = true
				b.stats.BatchedFields++
				if queued%httpScanLanes == 0 {
					w.extendRun(first, i, raw)
					if err = w.scanner.Flush(); err != nil {
						return err
					}
					compacted = false
					// The callback may also complete whole subsequent
					// batches, or the partial batch at the end of the frame.
					i = w.batchStart - 1
				}
				continue
			}
			first, prior = i, raw
			if reuseNeutralValues && memo != nil {
				if reserve, hit := memo.lookup(w, i, raw); reserve {
					// A pin requires its own callback. Exclude this lane
					// from adjacent runs, including on an admission scan.
					prior = nil
					if hit {
						raw = nil
					}
				}
			}
			if probeValues && repeats.admit(w, i, raw, &opts) {
				// The callback owns the original position in this batch.
				raw = nil
			} else if cache != nil && cache.lookup(w, i, raw) {
				// Keep the original batch position. Fast scalars finish
				// immediately, so observing this field early could change
				// floating-point sums, peer statistics and heap eviction.
				raw = nil
			}
			// Query and form slots are already unescaped for '+'. For
			// structured values a plus is data. Paths and cookies may
			// themselves carry serialized form data. Keep the raw view
			// and record any inferred conversion on the decoded view.
			if w.context.screen && b.slots[i].loc != LocPath && b.slots[i].loc != LocCookie {
				m := &w.views.fields[i]
				if m.quotedRecord && !w.legacyJSONStrings && b.slots[i].loc == LocBody && m.container == httpJSON &&
					m.component == httpValueOnly && !m.filename && !m.literal && !m.broken && !m.conflict &&
					!m.overflow && !m.truncated && !m.noTrack && !m.identifier && len(raw) == len(b.slots[i].value) {
					_, err = w.scanner.PushJSONString(i, raw)
				} else {
					_, err = w.scanner.PushLiteralPlus(i, raw)
				}
			} else {
				_, err = w.scanner.Push(i, raw)
			}
			if err != nil {
				return err
			}
			// A unique last value cannot auto-flush a compacted batch.
			if compacted && queued%httpScanLanes == 0 {
				if err = w.scanner.Flush(); err != nil {
					return err
				}
				compacted = false
			}
			continue
		}
		// Distinguish a completed scalar projection from an observation
		// omitted by a syntax budget. A cache hit goes through consume.
		if w.structure != nil {
			w.views.fields[i].fastScalar = true
		}
		w.observe(i, &v, nil, ragel.SyntaxWindow{}, pending, decimal)
		w.audit.field(w, i, &v, nil)
		clear(v[:Dim2xHasHTTPCtx])
	}
	st, err := w.scanner.Finish()
	if reuseHTTPValues && w.repeats != nil && w.repeats.err != nil {
		return w.repeats.err
	}
	b.stats.InputFields = len(b.slots)
	b.stats.PayloadBytes = w.budget.used
	b.stats.BatchedFields += st.Scanned
	b.stats.PayloadBatches += st.Batches
	return err
}

// Only apply the lexical linked-data adjustment if every raw and
// decoded hit names a scoped type label in the enclosing string.
func (m *httpFieldMeta) accountedTypes(sc *ragel.Scratch, e *payloadRulesEngine) bool {
	n := uint16(m.linkedTypes)
	if n == 0 || m.truncated || m.broken || m.conflict || m.residual || m.invalidEscapes != 0 {
		return false
	}
	id := e.ids.deserJavaJSON
	s := &sc.Stats
	return s.HasDecoded && cleanHTTPTextTracks(s) && s.URLEncBytes == 0 &&
		s.Backslashes == s.QuotesDouble && s.BytesTotal-s.NormLen == s.Backslashes &&
		sc.TrackChainHits(ragel.TrackRaw, id) == n && sc.TrackChainHits(ragel.TrackDecoded, id) == n
}

// Count logical lanes, including shared occurrences. Fast scalar
// observations do not consume lanes. Match RegionScanner's batch size.
const httpScanLanes = 8

// Look for runs and interleaved values in the same bounded preview.
// Both paths verify the full bytes and decoding mode at the point of use.
func regionReuseHints(fields [][]byte) (adjacent, recurring bool) {
	const preview = 3 * httpScanLanes
	if len(fields) < preview {
		return false, false
	}
	var recent [64]uint8
	for i, raw := range fields[:preview] {
		n := len(raw)
		if n < 2 || n > 256 {
			continue
		}
		var key int
		if n >= 8 {
			key = valueBucket(raw)
		} else {
			key = int(raw[0]*13 ^ raw[n/2]*29 ^ raw[n-1] ^ byte(n))
		}
		k := key & 63
		if j := int(recent[k]); j > 0 && bytes.Equal(fields[j-1], raw) {
			if j < i {
				return adjacent, true
			}
			adjacent = true
		}
		recent[k] = uint8(i + 1)
	}
	return adjacent, false
}

// Form a run only while its first lane is still pending.
// They must use the same plus and string-decoding mode. There is no
// retained input, hash collision risk or reuse between requests.
func (w *HTTPRegionWorkspace) shareLane(head, i int) bool {
	if head < w.batchStart {
		return false
	}
	h := &w.views.fields[head]
	if head+1+int(h.copies) != i || h.copies >= httpScanLanes-1 || !w.sameValueMode(head, i) {
		return false
	}
	h.copies++
	return true
}

func (w *HTTPRegionWorkspace) sameValueMode(head, i int) bool {
	b := &w.frame.batch
	h, m := &w.views.fields[head], &w.views.fields[i]
	if h.container != m.container || h.dotQuote || m.dotQuote ||
		m.identifier || h.identifier || m.quotedRecord || h.quotedRecord || m.argument != 0 || h.argument != 0 ||
		m.component != httpValueOnly || h.component != httpValueOnly {
		return false
	}
	loc := b.slots[i].loc
	if b.slots[head].loc != loc {
		return false
	}
	// Two cookie values both use the automatic plus decoder. A name or
	// a joint name=value view must not share the value's interpretation.
	// A shared lane still goes through captureLane and observe per field.
	if loc == LocCookie {
		return !h.broken && !m.broken && !h.truncated && !m.truncated &&
			!h.conflict && !m.conflict && !h.overflow && !m.overflow &&
			len(b.slots[head].value) == len(b.rawSlices[head]) && len(b.slots[i].value) == len(b.rawSlices[i])
	}
	return loc == LocQuery || loc == LocBody && (m.container == httpForm || m.container == httpJSON)
}

// Called at the last occupied lane of the current batch. Future blocks
// can be folded only if every field is identical, contiguous and would
// enqueue a lane. An incomplete block may be followed by an immediate
// scalar observation, so use one only at the very end of the frame.
func (w *HTTPRegionWorkspace) extendRun(head, i int, raw []byte) {
	data := w.frame.batch.rawSlices
	// copies is a uint8. A longer run starts a new group.
	stop := i + 1
	for stop < len(data) && stop-head <= 255 && bytes.Equal(raw, data[stop]) && w.sameValueMode(head, stop) {
		stop++
	}
	n := stop - i - 1
	if stop != len(data) {
		n -= n % httpScanLanes
	}
	w.views.fields[head].extraCopies = uint8(n)
}

// consume runs before the lane is reused. The temporary payload prefix is
// projected directly from the existing tracks. Do not rescan the winners.
func (w *HTTPRegionWorkspace) consume(i int, raw []byte, sc *ragel.Scratch) {
	w.batchStart = i + 1 + int(w.views.fields[i].copies) + int(w.views.fields[i].extraCopies)
	var repeated *httpRepeatedValue
	if reuseHTTPValues && w.views.fields[i].repeatSlot != 0 {
		raw = w.frame.batch.rawSlices[i]
		var hit bool
		repeated, hit = w.repeats.get(w, i, raw)
		if repeated == nil {
			return
		}
		sc = repeated.sc
		if hit {
			w.captureLane(i, len(raw), sc)
			w.embed.sc, w.embed.keepTypeEvidence = sc, false
			w.embed.witness.ready = false
			meta := &w.views.fields[i]
			var pending *pendingSpectrum
			if w.delaySpectrum {
				pending = &repeated.spectrum
			}
			w.observeRun(i, meta.copies, sc, &repeated.prefix, pending)
			meta.copies = 0
			return
		}
	}
	slot := -1
	if reuseNeutralValues {
		var hit bool
		if slot, hit = w.neutral.consume(i); hit {
			entry := w.neutral.prefix(slot)
			var v PVec2x
			copy(v[:88], entry.prefix[:])
			w.observe(i, &v, nil, entry.window, nil, false)
			return
		}
	}
	probe := w.headers.consume(i)
	if len(raw) == 0 {
		// Empty scalars never reach the scanner. This slot represents
		// a known neutral header. Recompute all peer features,
		// ranking, pooling and decision logic for the current request.
		entry := probe.entry
		var v PVec2x
		copy(v[:88], entry.prefix[:])
		w.observe(i, &v, nil, entry.window, nil, false)
		return
	}
	w.captureLane(i, len(raw), sc)
	meta := &w.views.fields[i]
	w.embed.sc = sc
	w.embed.keepTypeEvidence = meta.quotedRecord && !w.legacyJSONStrings && !meta.accountedTypes(sc, w.engine)
	var summary segmentSummary
	if w.refocus && w.content.mode != ContentOff {
		// Legacy Refocus can overwrite the lane with a window. Observers
		// requested a profile for the entire original region.
		w.content.beforeRefocus = describeViews(w.engine, sc, w.decodeLimit(), w.content.mode)
	}
	var v PVec2x
	var projection pendingSpectrum
	var pending *pendingSpectrum
	if w.delaySpectrum && (probe == nil || w.deferRawSketch) {
		pending = &projection
	}
	if w.deferRawSketch && len(raw) >= 5 && len(raw) <= maxPackedRegion {
		r := sc.TrackSubState(ragel.TrackRaw, w.engine.subs.regionGrams).(*regionSketchKeys)
		if len(r.keys) > 0 {
			// The same lane can be visited again. Keep its statistics
			// read-only and materialize into the field vector instead.
			pending.grams = r.keys
			pending.normalizedKeys = r.normalized
			pending.packedKeyBytes = r.packedKeyBytes
		}
	}
	if featureplan.Eager || !w.projectScannedToken(raw, &v, pending) {
		sp := SegmentSpan{Start: 0, End: len(raw), Kind: SegKindPlain}
		summarizePreScannedSegment(w.engine, &w.embed, raw, sp, 0, &summary)
		fullProjection.projectScannedSegment(w.engine, &w.embed, raw, raw, sp, SensitivityBalanced, sc.Stats.LexUnclosedQuote, sc.Stats.LexBracketImb, w.refocus, false, &summary, &v, pending)
		if w.refocus && sc.Stats.BytesTotal < len(raw) {
			w.refocused++
		}
		finalizeSingleSegmentGenre(&v, &summary, SensitivityBalanced)
	}
	// Finish a cache miss before ranking can drop or defer the prefix.
	// Borrowed gram keys are valid only for the current scanner lane.
	if probe != nil && projection.n != 0 {
		projection.finish(&v, &sc.Stats)
	}
	if reuseHTTPValues && repeated != nil {
		// Save the input to screening. Every field still has its own
		// metadata, context, peers, rank, evidence and admission.
		repeated.prefix, repeated.spectrum = v, projection
	}
	if meta.copies != 0 {
		// Adjacent copies can share a projection of the chosen view.
		if pending != nil && pending.n != 0 {
			pending.finish(&v, &sc.Stats)
		}
		w.observeRun(i, meta.copies, sc, &v, pending)
		meta.copies = 0
		return
	}
	// Check before and after screening. Some contextual exceptions
	// remove an otherwise active coordinate.
	if reuseNeutralValues && slot >= 0 && maxParamSlotAttack(&v) != 0 {
		slot = -1
	}
	w.observe(i, &v, &sc.Stats, sc.Stats.SyntaxWindow, pending, false)
	w.audit.field(w, i, &v, &summary)
	if reuseNeutralValues && slot >= 0 {
		w.neutral.remember(w, i, slot, &sc.Stats, &v, pending)
	}
	if probe != nil {
		probe.remember(w, &sc.Stats, &v)
	}
}

// Run once for each logical field, even when its scan is shared.
func (w *HTTPRegionWorkspace) captureLane(i, n int, sc *ragel.Scratch) {
	meta := &w.views.fields[i]
	meta.capture(sc)
	// A low-rank field may never own a slot. Preserve anomalous bytes
	// from every lane before top-K selection can discard their evidence.
	if w.context.screen && (!w.values.blockPass || !w.values.hardAnomaly || w.values.letterIndex != 0 || w.values.markerIndex != 0) {
		st := &sc.Stats
		f := w.frame.batch.slots[i]
		var allowedDecodeWS uint64
		if f.loc == LocBody || f.loc == LocQuery || f.loc == LocCookie || (f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))) {
			allowedDecodeWS = (1 << '\t') | (1 << '\n') | (1 << '\r')
		}
		strictPct := f.loc == LocQuery || (f.loc == LocBody && meta.container == httpForm)
		onlyMakoDefPct := st.HasDecoded && !st.NormValidUTF8 && !strictPct && st.ValidUTF8 && uint(i) < uint(len(w.frame.batch.rawSlices)) &&
			!hasNonLiteralPercentHexEscape(w.frame.batch.rawSlices[i])
		if st.NullBytes > 0 || st.Ctrls > 0 || !st.ValidUTF8 ||
			st.HasDecoded && ((!st.NormValidUTF8 && !onlyMakoDefPct) || (st.NormByteMask[0]&0xffffffff)&^allowedDecodeWS != 0 || st.NormByteMask[1]>>63 != 0) {
			w.values.hardAnomaly = true
		}
		if st.NullBytes > 0 || st.Ctrls > 0 || !st.ValidUTF8 ||
			st.HasDecoded && (!st.NormValidUTF8 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0) {
			w.values.markerIndex = w.markerCandidate(i, sc)
			if w.context.settings.body == i+1 && !w.values.blockPass {
				w.context.settings.layoutOnly = true
			} else {
				w.context.settings.layoutOnly = false
			}
			if !w.values.blockPass && !st.NormValidUTF8 && (meta.escapedLetters || meta.argument == ragel.SyntaxJSON) {
				w.values.letterIndex = i + 1
			} else {
				w.values.letterIndex = 0
			}
			w.values.blockPass = true
		}
	}
	if n > w.decodeLimit() {
		// The raw track still saw every byte. Decoded tracks are partial.
		meta.truncated = true
		w.frame.batch.stats.mark(HTTPFieldDecodeLimit)
	}
	if w.structure != nil && w.semantic == nil {
		w.observeStructure(i, sc)
	}
}

// The pre-screening vector depends only on the value and decoder.
// Keep all field-specific evidence, screening, ranking, budgets and
// floating-point updates in the original order, in the same callback.
func (w *HTTPRegionWorkspace) observeRun(first int, copies uint8, sc *ragel.Scratch, prefix *PVec2x, pending *pendingSpectrum) {
	m := &w.views.fields[first]
	end := first + int(copies) + 1
	w.observeSharedBatch(first, end, true, sc, prefix, pending)
	// Subsequent batches share a completed scan, but each value
	// retains its own location, metadata, trace, rank and admission.
	// Count each completed payload batch here instead of submitting
	// a batch of empty inputs to RegionScanner.
	for stop := end + int(m.extraCopies); end < stop; {
		next := min(stop, end+httpScanLanes)
		w.observeSharedBatch(end, next, false, sc, prefix, pending)
		w.frame.batch.stats.BatchedFields += next - end
		w.frame.batch.stats.PayloadBatches++
		end = next
	}
	m.extraCopies = 0
}

func (w *HTTPRegionWorkspace) observeSharedBatch(start, end int, captured bool, sc *ragel.Scratch, prefix *PVec2x, pending *pendingSpectrum) {
	for i := start; i < end; i++ {
		if !captured || i != start {
			w.captureLane(i, len(w.frame.batch.rawSlices[i]), sc)
		}
		v := *prefix
		var plan *pendingSpectrum
		if pending != nil {
			p := *pending
			plan = &p
		}
		w.observe(i, &v, &sc.Stats, sc.Stats.SyntaxWindow, plan, false)
	}
}

// Scalars and identifiers bypass ordinary field behavior inspection.
// They still own any decoded token evidence at their original index.
func (w *HTTPRegionWorkspace) inspectScalarToken(index int, loc ParamLocation) {
	if w.context.securityReport.active || w.context.telemetry.active {
		return
	}
	if (loc == LocQuery || loc == LocBody) && len(w.frame.batch.slots[index].name) >= 14 &&
		hasBeanOrBracketPrototypePath(w.frame.batch.slots[index].name) {
		if tier := httpBehaviorTier(HTTPBehaviorDeserialization, HTTPBasisUnknown); tier > w.context.evidenceTier {
			w.context.evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorDeserialization, Track: ragel.TrackRaw, Index: index, Location: loc}
			w.context.evidenceTier = tier
		}
		return
	}
	raw := w.frame.batch.rawSlices[index]
	if len(raw) < 8 {
		return
	}
	var kind HTTPBehavior
	switch loc {
	case LocPath:
		kind = peelURLPathBase64(raw)
	case LocQuery, LocBody, LocHeader, LocCookie:
		m := &w.views.fields[index]
		if m.semanticValue() && !m.filename && !m.fileContent && !m.literal && m.invalidEscapes == 0 {
			kind = encodedScalar(raw).behavior()
		}
		if kind == 0 && (loc == LocQuery || loc == LocBody) && m.component == httpValueOnly {
			mixed := hasMixedNonHexBase64(raw)
			if mixed {
				kind = tryDecodeBase64ExploitToken(raw)
			}
			if kind == 0 && (mixed || hexTransferSize(len(raw), raw[0])) {
				w.observeScalarTransfer(index, m, raw)
			}
		}
	}
	if kind != 0 {
		if tier := httpBehaviorTier(kind, HTTPBasisUnknown); tier > w.context.evidenceTier {
			w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: ragel.TrackDecoded, Index: index, Location: loc}
			w.context.evidenceTier = tier
		}
	}
}

func (w *HTTPRegionWorkspace) observe(index int, v *PVec2x, st *ragel.StreamStats, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal bool) {
	f := w.frame.batch.slots[index]
	if w.context.screen && w.context.evidence.Kind == 0 && (f.loc == LocHeader || f.loc == LocCookie) &&
		!w.context.securityReport.active && !w.context.telemetry.active {
		m, raw := &w.views.fields[index], w.frame.batch.rawSlices[index]
		if m.terminalCommand && m.semanticValue() && len(raw) == len(f.value) &&
			(st == nil || !st.HasFences && st.BytesTotal == len(raw) && st.NullBytes == 0) {
			w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
		}
	}
	if w.context.screen && w.context.evidence.Kind == 0 &&
		(st == nil && !decimal || st != nil && f.loc == LocPath && w.views.fields[index].identifier) {
		w.inspectScalarToken(index, f.loc)
	}
	if st != nil && w.context.screen && !w.views.fields[index].identifier {
		meta := &w.views.fields[index]
		observed, explained := w.recordEvidence(index, f, meta, st, v)
		if w.context.evidence.Kind == 0 {
			w.captureBehavior(index, w.embed.sc, v, explained == Dim2xFormatProtoAnomaly)
		}
		if explained != 0 {
			// The scalar role discharged the sole primitive. A derived
			// confirmation cannot survive after its parent disappears.
			v[explained], v[Dim2xMultiPrimConfirm] = 0, 0
		}
		w.observeIsland(index, f, meta, st, v, observed)
		if meta.argument == ragel.SyntaxJSON {
			meta.encodedLabels = verifiedLabels(f, meta, w.embed.sc, v)
		}
		if f.loc == LocPath && w.context.retrieve && st.HasDecoded && !meta.truncated && st.URLEncBytes > 0 &&
			(w.budget.pathField == index+1 || f.name == "_uri_path") {
			path := w.embed.sc.NormBytes()
			tail := path[max(0, len(path)-httpPrivateTailBytes):]
			if httpPrivateTarget(string(tail), len(tail)) {
				w.context.recordFieldSignal(index, f.loc)
				w.context.flags |= HTTPExposureProbe
			}
		}
		if (meta.container == httpJSON || meta.container == httpForm) && !meta.truncated && !meta.broken && !meta.conflict && st.BytesTotal == len(f.value) {
			if v[Dim2xSubOpenRedirect] >= minHTTPValueRisk && verifiedOriginMessage(f, meta, w.embed.sc, w.engine, v) {
				v[Dim2xSubOpenRedirect], v[DimPrimSSRFNetScheme], v[Dim2xMultiPrimConfirm] = 0, 0, 0
			}
			w.screenPrimitives(v, w.embed.sc)
		}
	}
	// Only empty fields, clean scalars and cached projections
	// arrive without scan stats. Cache admission requires zero risk.
	// A pure morphology projection sets no primitive coordinates. Screening
	// only suppresses existing coordinates. All other scans use the final risk.
	var risk float32
	if st != nil && !(w.embed.witness.ready && w.embed.witness.morphologyOnly) {
		risk = maxParamSlotAttack(v)
	}
	var score float32
	if m := &w.views.fields[index]; m.identifier {
		// Do not count a name as another value, a duplicate parameter
		// or an independent vote from the value model. A dotted label
		// alone cannot be a callback. A bare identifier is weaker than
		// the normal expansion threshold.
		w.totals.identifiers++
		w.totals.identifierBytes += len(f.value)
		m.shape, m.fit = fieldShape(v)
		m.risk = risk
		score = .01 + .02*risk
	} else {
		w.totals.observe(&w.views, index, f.loc, f.name, v, risk)
		if w.budget.business != nil {
			w.business.field(w, index, v, st)
		}
		score = httpRegionScore(v, risk)
		if w.collectGlobal {
			if decimal {
				w.global.observeDecimal(v)
			} else {
				w.global.observeSelected(v, f.loc, risk, score, window, w.values.globalPeaks)
			}
		}
		if r := w.ranker; r != nil && len(r.trees) != 0 {
			if pending == nil || pending.n == 0 {
				score = r.rank(v[:88], score)
			} else if p, ok := r.tryBandRank(v[:88], true); ok {
				score = regionPriority(p, score)
			} else {
				if !r.canDeferSpectrum(v[:88]) {
					pending.finish(v, st)
				}
				score = regionPriority(r.fullProbability(v[:88]), score)
			}
		}
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, score, risk)
		if st != nil && w.trace != nil {
			w.trace[index].InferredPlus = st.QueryPlusDecoded
			w.trace[index].NormalizedBytes = st.NormLen
		}
	}
	loc := locationIndex(f.loc)
	w.peak[loc] = max(w.peak[loc], score)
	if w.views.fields[index].identifier {
		if slot := w.identifiers.offer(index, score, v, window, st, pending); slot >= 0 {
			if w.content.mode != ContentOff {
				w.retainContent(slot, index, v, st)
			}
			if w.semantic != nil {
				w.semantic.captureName(w, slot, index, st != nil)
			} else if w.structure != nil {
				w.structure.retain(slot, index, true)
			}
		}
		return
	}
	if w.context.active {
		if w.context.screen && risk < minHTTPValueRisk && score >= minHTTPValueRank &&
			!neutralRankedField(f, &w.views.fields[index], st, w.embed.sc) {
			w.context.unresolvedConflict = true
		}
		w.context.fieldAt(index, f, &w.views.fields[index], v, score, st)
		if w.context.securityReport.active {
			w.context.securityReport.field(f, &w.views.fields[index], v, st, w.embed.sc, w.engine)
		}
	}
	if w.probe != nil && w.collectGlobal {
		w.probe.offer(index, score, risk, len(f.value), &w.views.fields[index], v, window)
	}
	slot, ok := w.top.Offer(index, score)
	if w.semantic != nil && w.semantic.values != nil {
		if ok {
			w.semantic.values.replace(w.semantic, slot)
		} else if st != nil {
			w.semantic.values.keep(w, -1, index, score)
		}
	}
	if ok {
		if slot < len(w.late) && w.late[slot].n != 0 {
			w.late[slot] = retainedSpectrum{}
		}
		if pending != nil && pending.n != 0 {
			if !w.delayKeys || w.values.active && (!w.values.filtering || risk >= minHTTPValueRisk) ||
				!w.saveSpectrum(slot, v, st, pending) {
				pending.finish(v, st)
			}
		}
		if w.semantic != nil {
			w.semantic.capture(w, slot, index, st != nil)
			if st != nil && w.semantic.values != nil {
				w.semantic.values.keep(w, slot, index, score)
			}
		} else if w.structure != nil {
			w.structure.retain(slot, index, false)
		}
		if w.content.mode != ContentOff {
			w.retainContent(slot, index, v, st)
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.values.active {
			w.values.capture(slot, index, w, v, risk, st)
		}
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, window)
			} else {
				w.windows[slot] = window
			}
		}
	}
	if index < w.sampling.active {
		w.sampling.retain(w, index, v, st, slot, ok)
	}
}

// Supplemental key slots are scored while their lane is live. They
// must not evict value vectors from a model trained on value inputs.
// The two bounded heaps are merged within the same total K limit.
type identifierSelection struct {
	top    ragel.RegionTopK
	fields []identifierSlot
}

type identifierSlot struct {
	prefix [88]float32
	window ragel.SyntaxWindow
}

func (s *identifierSelection) reset(c ragel.RegionSelection) {
	// Validated by the value heap before framing.
	_ = s.top.Reset(c)
	s.fields = s.fields[:0]
}

func (s *identifierSelection) offer(i int, score float32, v *PVec2x, window ragel.SyntaxWindow, st *ragel.StreamStats, pending *pendingSpectrum) int {
	if slot, ok := s.top.Offer(i, score); ok {
		// Name rank and shape use neither transitions nor sketch. Finish
		// retained names here, before the scanner releases the lane.
		if pending != nil && pending.n != 0 {
			pending.finish(v, st)
		}
		if slot == len(s.fields) {
			s.fields = append(s.fields, identifierSlot{})
		}
		copy(s.fields[slot].prefix[:], v[:88])
		s.fields[slot].window = window
		return slot
	}
	return -1
}

func (s *identifierSelection) finish(n, limit int, discarded *int, highest *float32) []ragel.RegionRank {
	keys := s.top.Finish()
	d, h := s.top.Discarded()
	if limit > 0 && n+len(keys) > limit {
		h = max(h, keys[limit-n].Score)
		d += n + len(keys) - limit
		keys = keys[:limit-n]
	}
	*discarded += d
	*highest = max(*highest, h)
	return keys
}

var nonFieldWord = func() [4]uint64 {
	m := ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
	for i := range m {
		m[i] = ^m[i]
	}
	return m
}()

// Preserve scan order and HTTP observations for every candidate.
// Refocus and audits also consume the segment summary.
func (w *HTTPRegionWorkspace) projectScannedWord(raw []byte, v2 *PVec2x, pending *pendingSpectrum) bool {
	st := &w.embed.sc.Stats
	return !st.HasDecoded && st.B64Len == 0 && !w.refocus && w.audit.contentMin() == 0 &&
		w.projectRawWord(raw, v2, pending)
}

// Dotted names can activate rules. Require the completed raw track,
// including EOF effects, to confirm the only signals are morphological.
func (w *HTTPRegionWorkspace) projectRawWord(raw []byte, v2 *PVec2x, pending *pendingSpectrum) bool {
	ws, eng := &w.embed, w.engine
	sc := ws.sc
	st := &sc.Stats
	n := len(raw)
	if n == 0 || st.BytesTotal != n || st.HasAnyRawByte(&nonFieldWord) ||
		st.HasFences || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HexUniEsc != 0 ||
		st.NullBytes != 0 || st.NestedLayers != 0 || st.URLEncBytes != 0 {
		return false
	}
	if shape, full := eng.fieldEffects(sc, ragel.TrackRaw); shape || full {
		return false
	}
	if eng.wordNeedsClassical(raw, sc) || (n >= 8 && (raw[0]|0x20) == 'a' && (raw[1]|0x20) == 'c' && (raw[2]|0x20) == 'e' && (raw[3]|0x20) == 'd') {
		absent := absentClassical(sc, ragel.TrackRaw, eng)
		if cm, ok := inspectClassicalField(raw, st.RawByteMask, true, absent); ok || cm != (classicalInspectMatch{}) {
			return false
		}
	}
	ws.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
	ws.cv.syncFromStats(st)
	eng.projectByteStats(sc, n, n, 0, v2)
	if v2[DimB64JWTLike] >= .85 && st.RawTrim.LastByte != '.' {
		v2[Dim2xSuppressCleanStruct] = .95
	}
	projectSpectrum(v2, st, n, nil, false, nil, pending)
	return true
}

// Work from the final scan state, including EOF, before ranking. A plain
// word needs fewer checks than a field with punctuation or escapes.
func (w *HTTPRegionWorkspace) projectScannedToken(raw []byte, v2 *PVec2x, pending *pendingSpectrum) bool {
	if w.projectScannedWord(raw, v2, pending) {
		return true
	}
	return w.projectTextMorphology(raw, v2, pending)
}

func printableFieldTrack(mask *[4]uint64) bool {
	return mask[2]|mask[3]|(mask[0]&0xffffffff)|(mask[1]>>63) == 0
}

func fieldDocumentCandidate(st *ragel.StreamStats, dec bool, data []byte) bool {
	return len(data) >= 4 && st.HasAnyActiveByte(dec, &maskRegexRuleCand) && possibleRegexDocument(st, dec, data) ||
		len(data) >= 24 && st.HasAnyActiveByte(dec, &maskCfgLogCand) && possibleLogDocument(st, dec, data)
}

// On two ASCII tracks without other transformations, each
// ordinary %HH accounts for exactly two bytes of contraction. A raw
// encoded high byte would remain high or cause another transformation.
// A double escape would leave an interior '%' or change a later layer.
// The last two bytes alone cannot hold a complete encoded byte.
// Call only after checking both tracks in projectTextMorphology.
func (w *HTTPRegionWorkspace) fieldMayNeedGhost(st *ragel.StreamStats, norm []byte) bool {
	const entities = 1<<'&' | 1<<'#'
	if st.NormHighBytes != 0 || st.NestedLayers != 1 || st.BytesTotal > w.decodeLimit() ||
		st.RawByteMask[0]&entities == entities || st.NormLen != len(norm) ||
		st.BytesTotal-len(norm) != 2*(st.URLEncBytes/3) {
		return true
	}
	return st.NormByteMask[0]&(1<<'%') != 0 && len(norm) >= 3 && bytes.IndexByte(norm[:len(norm)-2], '%') >= 0
}

func (w *HTTPRegionWorkspace) completeLetterField(st *ragel.StreamStats, norm []byte) bool {
	n, m := st.BytesTotal, &st.NormByteMask
	// Only accept a complete percent layer whose non-ASCII bytes
	// all belong to letters. Keep the full path for capped genre
	// counts and the raw narrowing check for every Unicode field.
	escapes := int(st.Freq['%'])
	if m[0]&1 != 0 || !st.NormValidUTF8 || st.NormHighBytes == 0 || st.NormHighBytes != st.NormLetterBytes ||
		st.NestedLayers != 1 || st.BidiMarkHits != 0 || n > w.decodeLimit() ||
		st.URLEncBytes != 3*escapes || n-len(norm) != 2*escapes || m[0]&(1<<'%') != 0 ||
		len(norm) != st.NormLen || len(norm) > genreCapLimit(norm) {
		return false
	}
	return true
}

func finishDecodedLetterProse(st *ragel.StreamStats, v2 *PVec2x) {
	// fieldEffects excluded word, code and markup slots on both tracks.
	score, prose := proseSignals(0, st.NormBlanks, st.NormHighBytes)
	// The ordinary text path already adjusted encoding density. The genre
	// score can only raise the prose coordinate, without a second adjustment.
	if v2[DimQuoteImbalance] < .48 && spacedProse(st.Spaces, true, st, score) {
		raisePlainTextSuppression(v2)
	}
	if prose {
		finalizeSingleSegmentGenre(v2, &segmentSummary{unfencedProseByte: st.NormLen}, SensitivityBalanced)
	}
}

// A chain, an unclassified flag or a grammar slot on either track
// requires full projection. Printable raw ASCII excludes binary signals.
// Keep the leading and trailing syntax tests independent of the flags.
func (w *HTTPRegionWorkspace) projectTextMorphology(raw []byte, v2 *PVec2x, pending *pendingSpectrum) bool {
	ws, eng := &w.embed, w.engine
	sc := ws.sc
	st := &sc.Stats
	n := len(raw)
	dec := st.HasDecoded
	if n == 0 || st.BytesTotal != n || w.refocus || w.audit.contentMin() != 0 ||
		st.HasFences || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HexUniEsc != 0 || st.NullBytes != 0 || st.HTMLEntCount != 0 ||
		!printableFieldTrack(&st.RawByteMask) || st.Backslashes != 0 || st.RawTrim.LastByte == '#' {
		return false
	}
	// The Base64 view participates in the chain summary and the independent
	// serialization marker. Genre, URI and byte witnesses use only the raw
	// and normalized tracks. Keep the Base64 length and its sketch even
	// when it adds no primitive. An oversized chain mask falls back too.
	var b64 *[SketchDimCount]float32
	if st.B64Len > 0 {
		if sc.TrackActiveChainMask(ragel.TrackBase64) != 0 || sc.TrackHasFlag(ragel.TrackBase64, eng.flags.javaSerMagic) {
			return false
		}
		if st.B64Len >= 6 {
			b64 = &st.B64Sketch12
		}
	}
	rawShape, full := eng.fieldEffects(sc, ragel.TrackRaw)
	if full || rawShape && sc.TrackHasAnyFlag(ragel.TrackRaw, &eng.textReject) {
		return false
	}
	var decShape bool
	activeTr := ragel.TrackRaw
	var norm []byte
	if dec {
		// Binary density and unusual whitespace depend on the raw
		// spelling. Decoded ASCII controls still participate in the
		// normalized grammar, document checks and byte witnesses.
		m := &st.NormByteMask
		if st.URLEncBytes < 3 || st.NormLen == 0 || st.NormTrim.LastByte == '#' {
			return false
		}
		if m[2]|m[3]|(m[0]&1) != 0 && !w.completeLetterField(st, sc.NormBytes()) {
			return false
		}
		decShape, full = eng.fieldEffects(sc, ragel.TrackDecoded)
		if full || decShape && sc.TrackHasAnyFlag(ragel.TrackDecoded, &eng.textReject) {
			return false
		}
		activeTr = ragel.TrackDecoded
		norm = sc.NormBytes()
	}
	// A URL cue may carry a score without a chain or a primitive flag.
	if rawShape || decShape {
		if eng.urlRegisterActive(sc, ragel.TrackRaw) || dec && eng.urlRegisterActive(sc, ragel.TrackDecoded) {
			return false
		}
	}
	// Raw byte witnesses and document parsers do not require a chain.
	if fieldDocumentCandidate(st, false, raw) || dec && fieldDocumentCandidate(st, true, norm) {
		return false
	}
	if !dec || w.fieldMayNeedGhost(st, norm) {
		if gm, ok := inspectGhostBitsWithStats(raw, false, true, st); ok || gm != (ghostBitsMatch{}) {
			return false
		}
	}
	if cm, ok := inspectClassicalField(raw, st.RawByteMask, true, eng.fieldAbsent(sc, ragel.TrackRaw, rawShape)); ok || cm != (classicalInspectMatch{}) {
		return false
	}
	if dec {
		if cm, ok := inspectClassicalField(norm, st.NormByteMask, true, eng.fieldAbsent(sc, ragel.TrackDecoded, decShape)); ok || cm != (classicalInspectMatch{}) {
			return false
		}
	}
	ws.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
	ws.cv.syncFromStats(st)
	eng.projectByteStats(sc, n, n, st.B64Len, v2)
	// With no independent genre slots, prose can only come from
	// morphology. The normalized view may change that interpretation.
	eng.projectEncodingAndDelimiters(sc, &ws.cv, n, n, st.LexUnclosedQuote, st.LexBracketImb, v2)
	if rawShape {
		v2[DimStructuredLike] = computeStructuredLikeTrack(sc, ragel.TrackRaw, eng, false, false)
	}
	if decShape {
		v2[DimStructuredLike] = maxF32(v2[DimStructuredLike], computeStructuredLikeTrack(sc, ragel.TrackDecoded, eng, false, false))
	}
	if rawShape || st.Slashes >= 2 {
		v2[DimURIPathLike] = computeURIPathLikeTrack(sc, eng, st.Slashes, 0, st.Spaces, 0)
	}
	if st.Spaces != 0 {
		v2[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, st.Alphas, st.Vowels, st.Spaces, st.Symbols)
	}
	if dec {
		projectNormalizedText(sc, v2)
	}
	if v2[DimQuoteImbalance] < .48 {
		suppressPlainText(st, dec, st.URLEncBytes >= 3, false, v2)
	}
	if (rawShape || decShape) && v2[DimQuoteImbalance] < .45 {
		suppressSafeURI(sc, eng, activeTr, v2)
	}
	suppressCleanStructure(st, v2)
	projectSpectrum(v2, st, n, nil, dec, b64, pending)
	if dec && st.NormHighBytes != 0 {
		finishDecodedLetterProse(st, v2)
	}
	return true
}

func (eng *payloadRulesEngine) urlRegisterActive(sc *ragel.Scratch, tr ragel.TrackKind) bool {
	r := &eng.regs
	return sc.TrackReg(tr, r.obfSSRFRisk)|sc.TrackReg(tr, r.obfRedirRisk)|sc.TrackReg(tr, r.bareOpenRedirScore) != 0
}
