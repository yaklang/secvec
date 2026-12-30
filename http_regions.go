//go:build minirehs_regions

package secvec

import (
	"bytes"
	"errors"
	"math"
	"unsafe"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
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
	// SparseActive opts standalone SelectHTTPRegionsInto into IsZeroSignal skipping.
	SparseActive bool
	// DisableSparseActive disables IsZeroSignal skipping for legacy dense tests.
	DisableSparseActive bool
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
	work                          *HTTPWork
	execution                     []FieldExecution // optional, diagnostic workers only
	families, familyScratch       *familyTrace
	semantic                      *httpSemanticState
	business                      *httpBusinessCapture
	audit                         httpFeatureAudit
	content                       httpContentSlots
	sampling                      edgeSampling
	headers                       *headerProjectionCache
	sharedPrefixes                *projectionTable
	rankOutput                    rankedProjection
	receipt                       fieldReceipt
	neutral                       *valueMemo
	byteBudget                    HTTPByteBudget
	bulkSlots                     chan struct{}
	framing                       HTTPFramingOptions
	identifiers                   identifierSelection
	frame                         httpFlowScratch
	context                       httpContextState
	values                        httpValueScratch
	review                        []HTTPReviewCandidate
	reviewInputs                  []HTTPReviewFacts
	trace                         []HTTPFieldTrace
	wireTrace                     *httpWireTrace
	resultTrace                   httpWireTrace
	resultSpans                   []HTTPFieldSpan
	foldedTrace                   map[int]HTTPFieldSpan // optional whole-field windows for offline diagnostics
	structure                     *httpStructures
	probe                         *httpSelectionProbe
	proofPlan                     func(int) (ragel.SyntaxOptions, ragel.LexicalReducer)
	collectGlobal, collectWindows bool
	omitKeySketch                 bool
	legacyJSONStrings             bool
	global                        HTTPGlobalVector
	aggregate                     HTTPGlobalFacts
	rankInputs                    []httpRankInput
	windows                       []ragel.SyntaxWindow
	ranker                        *HTTPRegionRanker
	refocus, delaySpectrum        bool
	delayKeys                     bool
	deferRawSketch                bool
	scalarSpelling                scalarSpelling
	scalarToken                   *morpheme.TerminalToken

	batchStart         int // first field that may still be pending in a scanner lane
	rankUntil          int // exclusive end of a group that must enter ranking
	refocused          int
	groupPeak          int
	originHostHash     uint64
	originDomainHash   uint64
	timingHostHash     uint64
	preUploadSlot      int
	preUploadBeh       HTTPBehavior
	preUploadReady     bool
	short              httpShortGroups
	mediumGroups       []httpGroupRow
	largeGroups        []httpGroupRow
	budget             httpRegionBudget
	views              httpParamViews
	totals             httpFieldTotals
	effectPlan         *ragel.EffectPlan
	scanner            *ragel.RegionScanner
	fieldPlans         [8]*ragel.RegionPlan
	roleSkips          *[ragel.MaxFieldRoles]uint64
	dispatchFn         ragel.RegionReceiver
	receiveFn          ragel.RegionReceiver
	refocusFn          ragel.RegionWindowRefocus
	commitPinned       ragel.RegionCommit
	cookieOutput       cookieRecordOutput
	engine             *payloadRulesEngine
	embed              embedWorkspace
	top                ragel.RegionTopK
	selection          ragel.RegionSelection
	keptValues         int
	worstValueScore    float32
	sparseActive       bool
	zeroActiveRequest  bool
	forceAllLamps      bool
	islandDiag         *islandDiagSession
	projectionStats    ProjectionStats
	zeroSignalValues   int
	zeroSignalSkipped  int
	zeroSignalBytes    int
	zeroSigPeaks       [10]float32
	zeroSigSums        [8]float32
	zeroSigWindow      [8]float32
	activeCookieValues int
	postCache          postC99EvalCache
	projections        fieldProjections
	layers             [httpScanLanes]*admissionLayer
	prefixes           [][88]float32
	late               []retainedSpectrum
	out                []HTTPRegion
	peak               [5]float32
	preSkipDecBuf      [4096]byte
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
	w.keptValues = 0
	w.worstValueScore = float32(math.Inf(1))
	w.projectionStats = ProjectionStats{}
	w.zeroSignalValues = 0
	w.zeroSignalSkipped = 0
	w.zeroSignalBytes = 0
	w.zeroSigPeaks = [10]float32{}
	w.zeroSigSums = [8]float32{}
	w.zeroSigWindow = [8]float32{}
	w.activeCookieValues = 0
	w.zeroActiveRequest = false
	w.postCache = postC99EvalCache{index: -1}
	w.sparseActive = w.computeSparseActiveEligible(cfg, global)
	if err := w.top.Reset(cfg.Selection); err != nil {
		return HTTPRegionReport{}, err
	}
	w.selection = cfg.Selection
	if global && w.probe != nil {
		if err := w.probe.begin(windows, w.sparseActive); err != nil {
			return HTTPRegionReport{}, err
		}
	}
	if w.scanner == nil {
		w.engine = getRulesEngine()
		w.effectPlan = defaultHTTPFieldEffects()
		scanner, err := w.engine.prog.NewRegionScanner()
		if err != nil {
			return HTTPRegionReport{}, err
		}
		w.scanner = scanner
		w.receiveFn = w.receiveField
		w.refocusFn = w.windowRefocus
		w.commitPinned = w.commitPinnedProjection
		if w.structure != nil {
			if err := w.scanner.SetLexicalPlan(w.structurePlan); err != nil {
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
		w.aggregate = HTTPGlobalFacts{}
	}
	w.views.fields = w.views.fields[:0]
	w.views.references = w.views.references[:0]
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
	if w.collectGlobal || w.values.active && !w.values.filtering {
		w.values.submitted = w.values.submitted[:0]
		w.budget.valueDetails = &w.values
	}
	w.budget.fold.enabled = w.context.screen || w.wireTrace == &w.resultTrace
	if t := w.wireTrace; t != nil && t.body.HTTPSourceMap != nil {
		w.budget.source = &t.body
	}
	defer w.releaseInput()

	var fd FlowDissection
	// A string view keeps large requests from allocating a separate string per
	// value. Like the returned names, this is only borrowed from the input.
	if ragel.WorkEnabled && w.work != nil {
		w.beginWork(b, len(rawReq))
		defer w.finishWork()
	}
	rawString := unsafe.String(unsafe.SliceData(rawReq), len(rawReq))
	dissectHTTP(rawReq, nil, FlowMeta{}, rawString, &fd, &w.frame, nil, true)
	if w.context.active {
		w.context.begin(&fd, b)
		if w.context.screen && (fd.Method == "GET" && !w.context.retrieve || fd.Method == "POST" || fd.Method == "PUT") {
			w.context.settings = settingSlots(b)
		}
		if w.sparseActive && ((w.context.telemetry.active && w.context.builder == nil) || w.context.securityReport.active) {
			w.sparseActive = false
			if err := w.top.Reset(cfg.Selection); err != nil {
				return HTTPRegionReport{}, err
			}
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
		if w.sparseDropsZeroSignalTopK() {
			selection.MinK = 0
		}
		w.identifiers.reset(selection)
		b.flushIdentifiers()
	}
	// A large envelope can contain only small values. Count contention
	// as a coverage gap only if the standard scan actually omitted bytes.
	if w.budget.bulkBusy && b.stats.Issues&HTTPPayloadLimit != 0 {
		b.stats.mark(HTTPBulkBusy)
	}
	n := len(b.slots)
	if w.islandDiag != nil {
		w.islandDiag.beginRequest(n)
		if w.islandDiag.collectHits {
			w.islandDiag.bindFields(b.slots, b.rawSlices)
			w.islandDiag.wire = rawReq
		}
	}
	if w.execution != nil {
		w.initExecution(n)
	}
	if w.structure != nil {
		w.structure.begin(n, fd.ContentType)
	}
	if w.trace != nil || w.wireTrace != nil {
		w.initTrace(n)
	}
	if ragel.WorkEnabled && w.work != nil {
		w.work.fieldsOf(b, rawReq)
		if w.sparseActive {
			w.work.add("sparse-message", "", len(rawReq))
		} else {
			w.work.add("dense-message", "", len(rawReq))
		}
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
	w.delayKeys = w.delaySpectrum && (cfg.Selection.ExpandAt > 0 || cfg.Selection.MaxK > 0 && cfg.Selection.MaxK < n)
	if w.budget.timingSeen && len(w.budget.timingHost) > 0 {
		w.timingHostHash = fnv1a64Bytes(w.budget.timingHost)
	} else {
		w.timingHostHash = 0
	}
	w.originHostHash, w.originDomainHash = fnv1a64LowerHost(b.wireIntegrity.firstHost)
	w.prepareUploadContext(&fd, b)
	if err := w.scan(rawReq); err != nil {
		clear(w.late)
		return HTTPRegionReport{}, err
	}
	w.observeBindingConflict(b)
	w.commitUploadContext(b)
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
	w.zeroActiveRequest = w.sparseActive && w.keptValues == 0
	ranks := w.top.Finish()
	discarded, highest := w.top.Discarded()
	if w.sparseActive {
		discarded += w.zeroSignalSkipped
	}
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
	if (selected > 0 || w.sampling.active > 0 || w.probe != nil) &&
		(w.views.snapshot || !w.omitKeySketch || cfg.Model != nil || w.sampling.active > 0 || w.probe != nil) {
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
	if w.views.snapshot {
		w.views.snapshot = false // Sampling and probes are not retained ranks.
	}
	if w.sampling.active > 0 {
		w.sampling.finish(w, route, count)
	}
	if global {
		w.aggregate.context.capture(w, values, count)
		w.aggregate.complete = w.values.globalPeaks == nil
		w.aggregate.project(&w.global)
		if w.probe != nil {
			w.probe.finish(w, route, count)
		}
	}
	// Reusing a nonempty selection's storage must not change the next
	// empty report's representation. Keep its capacity on the workspace.
	selectedFields := w.out
	if len(selectedFields) == 0 {
		selectedFields = nil
	}
	return HTTPRegionReport{
		Fields: selectedFields, Stats: b.stats, Refocused: w.refocused,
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

// Only the producer of a byte- and mode-identical shared scan may
// advance ownership of offsets and projections to an adjacent field.
// No role, label, name-dependent evidence or verdict travels with it.
func (w *HTTPRegionWorkspace) shareValueFacts(prev, next *httpFieldMeta) {
	next.shareValueFacts(prev)
	if w.projections.meta == prev {
		w.projections.meta = next
	}
}

// Only the original wire track may contribute a complete transfer.
func (w *HTTPRegionWorkspace) wireProjection(m *httpFieldMeta, st *ragel.StreamStats) *fieldProjections {
	if m != nil && (m == w.projections.meta && w.projections.records != nil || maskHas(&st.RawByteMask, '%') || maskHas(&st.RawByteMask, '\\') || maskHas(&st.NormByteMask, '\\')) {
		return w.fieldViews(m)
	}
	return nil
}

func (w *HTTPRegionWorkspace) fieldViews(m *httpFieldMeta) *fieldProjections {
	if m != w.projections.meta {
		w.projections.reset()
		w.projections.meta = m
		if m != nil && m.headerRef != 0 {
			if c := w.views.headerReference(m); c != nil {
				w.projections.links[0] = referenceField{ready: true, facts: c.source}
			}
		}
		if m != nil && m.pendingLayer != 0 {
			if a := w.layers[m.pendingLayer-1]; a != nil && a.owner == m {
				w.projections.lane[0] = a.layer
			}
		}
	}
	return &w.projections
}

func (w *HTTPRegionWorkspace) releaseInput() {
	w.rankOutput.spectrum = pendingSpectrum{}
	w.receipt = fieldReceipt{}
	if h := w.structure; h != nil {
		h.facts = ragel.SyntaxFacts{}
		h.readings = ragel.Interpretations{}
		if s := w.semantic; s != nil {
			s.facts = ragel.SyntaxFacts{}
			s.readings = ragel.Interpretations{}
			s.suffix = ragel.Interpretations{}
		}
	}
	w.projections.release()
	w.scalarSpelling.reset()
	for _, a := range w.layers {
		if a != nil && a.owner != nil {
			a.release()
		}
	}
	if r := &w.budget; r.bulkHeld {
		<-r.bulkSlots
		r.bulkHeld = false
	}
	w.budget.source = nil
	w.budget.fold = httpFoldTrace{}
	w.budget.timingHost = nil
	b := &w.frame.batch
	clear(w.views.cookieMask[:b.cookieProjections])
	b.cookieProjections = 0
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
}

const httpRegionDecodeLimit = 8192
const defaultHTTPScreenDecodeBytes = 128 << 10

func (w *HTTPRegionWorkspace) decodeLimit() int {
	if w.context.screen {
		return max(w.budget.decodeBytes, w.budget.bulkField)
	}
	return httpRegionDecodeLimit
}

// The four standard screen profiles differ only in their syntax window
// and deferred key receiver. Never retain input, policy or message limits
// in a profile. A custom budget or content observer binds its own options.
func (w *HTTPRegionWorkspace) beginFields(opts ragel.StreamOptions) error {
	w.cookieOutput = cookieRecordOutput{plan: w.effectPlan}
	if err := w.bindFieldPlan(opts); err != nil {
		return err
	}
	if w.refocus {
		if w.refocusFn == nil {
			w.refocusFn = w.windowRefocus
		}
		w.scanner.SetWindowPlan(w.refocusFn, vecplan.FocusWindow())
	} else {
		w.scanner.SetWindowRefocus(nil)
	}
	if w.commitPinned == nil {
		w.commitPinned = w.commitPinnedProjection
	}
	if w.sparseActive || !featureplan.Eager {
		if err := w.scanner.SelectEdges(wordEdges); err != nil {
			return err
		}
	}
	if w.context.screen {
		if err := w.scanner.SelectShortLayout(fieldplan.ShortLayout()); err != nil {
			return err
		}
	}
	if w.commitPinned != nil && (len(w.frame.batch.committed) > 0 || w.headers != nil || reuseNeutralValues && w.neutral != nil) {
		return w.scanner.SetCommit(w.commitPinned)
	}
	return nil
}

var (
	httpFastIdentVetoMasks = func() (out [8][2]uint64) {
		lits := fieldplan.PrototypeLiterals()
		for idx, lit := range lits {
			if idx >= len(out) {
				break
			}
			var m0, m1 uint64
			for k := 0; k < len(lit.Text); k++ {
				c := lit.Text[k]
				lc := c | 32
				if lc >= 'a' && lc <= 'z' {
					m1 |= uint64(1) << (lc - 64)
				} else if c < 64 {
					m0 |= uint64(1) << c
				} else if c < 128 {
					m1 |= uint64(1) << (c - 64)
				}
			}
			out[idx] = [2]uint64{m0, m1}
		}
		return
	}()
	httpFastPrefix4Veto = [4]uint32{
		uint32('a') | (uint32('c') << 8) | (uint32('e') << 16) | (uint32('d') << 24),
		uint32('r') | (uint32('o') << 8) | (uint32('0') << 16) | (uint32('a') << 24),
		uint32('y') | (uint32('v') << 8) | (uint32('6') << 16) | (uint32('6') << 24),
		uint32('t') | (uint32('v') << 8) | (uint32('q') << 16) | (uint32('r') << 24),
	}
)

func (w *HTTPRegionWorkspace) dispatchRegionOutput(out ragel.RegionOutput) {
	if cls, ok := out.Meta().FastScalar(); ok {
		w.commitFastScalarOutput(out, cls)
		return
	}
	w.receiveFn(out)
}

func (w *HTTPRegionWorkspace) commitFastScalarOutput(out ragel.RegionOutput, cls ragel.ScalarClass) {
	i := out.Index()
	n := out.Width()
	if w.neutral != nil {
		w.neutral.consume(i)
	}
	w.resetPostC99Cache(i)
	w.batchStart = i + 1
	if w.views.fields[i].identifier {
		w.skipZeroSignalIdentifier(i, n)
		return
	}
	var shape uint8
	var fit float32
	switch cls {
	case ragel.ScalarEmpty:
		shape, fit = 0, 0
	case ragel.ScalarBooleanNull:
		shape, fit = uint8(DimAlphaIdentPurity+1), 1
	case ragel.ScalarInteger, ragel.ScalarDecimal:
		shape, fit = uint8(DimNumericPurity+1), 1
	case ragel.ScalarUUID, ragel.ScalarHexDigest:
		shape, fit = uint8(DimHashLike+1), 1
	case ragel.ScalarCleanSlash, ragel.ScalarDateTime:
		shape, fit = uint8(DimURIPathLike+1), 0.9
	case ragel.ScalarQuotedHex:
		shape, fit = uint8(DimAlphaIdentPurity+1), 0.22
	default:
		shape, fit = uint8(DimAlphaIdentPurity+1), 1
	}
	if !w.needsSparseProjection(i) {
		w.commitZeroSignalValue(i, n, shape, fit, &out, nil, nil)
		return
	}
	w.admitSparseScalarOut(i, w.frame.batch.rawSlices[i], shape, fit, &out, nil)
}

func (w *HTTPRegionWorkspace) fastScalarPolicy(index int, raw []byte, extendedFast, noObserver bool, dl int) ragel.FastScalarPolicy {
	n := len(raw)
	if !w.sparseActive || index < w.rankUntil {
		return ragel.FastScalarNone
	}
	fm := &w.views.fields[index]
	if fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack ||
		fm.dotQuote || fm.invalidEscapes != 0 || fm.terminalCommand {
		return ragel.FastScalarNone
	}
	f := &w.frame.batch.slots[index]
	withinDecode := dl <= 0 || n <= dl
	if fm.identifier {
		if fm.argument != 0 {
			return ragel.FastScalarNone
		}
		if n == 0 {
			return ragel.FastScalarEmpty
		}
		if !disableExtendedFastScalar && withinDecode && w.structure == nil && f.loc != LocPath && n <= 64 {
			return ragel.FastScalarIdent
		}
		return ragel.FastScalarNone
	}
	if fm.literal {
		if noObserver && fm.argument == 0 && f.loc == LocBody && fm.container == httpJSON && fm.component == httpValueOnly && n <= maxPendingDecimal {
			return ragel.FastScalarBoolNull | ragel.FastScalarUnsignedInt | ragel.FastScalarSignedInt | ragel.FastScalarDecimal
		}
		return ragel.FastScalarNone
	}
	if fm.argument != 0 && !(fm.argument == ragel.SyntaxJSON && f.loc == LocBody && fm.container == httpJSON) {
		return ragel.FastScalarNone
	}
	if fm.component != httpValueOnly || fm.filename || fm.fileContent || fm.boundEvent || fm.eventCandidate {
		return ragel.FastScalarNone
	}
	if w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody) {
		return ragel.FastScalarNone
	}
	if n == 0 {
		return ragel.FastScalarEmpty
	}
	beanProtoName := (f.loc == LocQuery || f.loc == LocBody) && len(f.name) >= 14 && fm.binding(f.name)&bindingBean != 0
	var pol ragel.FastScalarPolicy
	if !beanProtoName && n <= maxPendingDecimal && !(f.loc == LocPath && (f.name == "_protocol" || f.name == "_uri_path")) {
		pol |= ragel.FastScalarUnsignedInt
		if f.loc != LocPath && noObserver {
			pol |= ragel.FastScalarSignedInt
		}
	}
	if f.loc == LocPath {
		if !disableExtendedFastScalar && noObserver && f.name != "_protocol" && f.name != "_uri_path" &&
			!fm.binding(f.name).affectsValue() && w.frame.batch.wireIntegrity.simplePath() {
			pol |= ragel.FastScalarUUID
			if n <= 64 {
				pol |= ragel.FastScalarHexDigest
			}
		}
		return pol
	}
	if !beanProtoName && noObserver && !disableExtendedFastScalar {
		pol |= ragel.FastScalarUUID
		if f.loc == LocCookie || f.loc == LocHeader {
			pol |= ragel.FastScalarHexDigest
		} else if (f.loc == LocBody || f.loc == LocQuery) && n >= 16 && n <= 128 &&
			!fm.binding(f.name).affectsValue() && !fm.hasNameUse(f.name, useDirective|useRoute|useTarget) &&
			!(hexTransferSize(n, raw[0]) && morpheme.MayHaveTextTransferASCII(raw)) &&
			!mayDecodePrintableUTF8B64Lead(raw) {
			pol |= ragel.FastScalarHexDigest
		}
		if f.loc == LocHeader && (f.name == "etag" || f.name == "if-none-match") {
			pol |= ragel.FastScalarQuotedHex
		}
		if extendedFast && withinDecode && !fm.binding(f.name).affectsValue() {
			pol |= ragel.FastScalarDateTime
			if n <= 20 && !(f.loc == LocHeader && isProxyTrustHeaderName(f.name)) && !((f.loc == LocQuery || f.loc == LocBody) && fm.hasNameUse(f.name, useDirective|useRoute|useTarget)) {
				pol |= ragel.FastScalarDecimal
			}
		}
	}
	if extendedFast && withinDecode && !fm.binding(f.name).affectsValue() {
		if f.loc == LocCookie || ((f.loc == LocQuery || f.loc == LocBody) && !fm.hasNameUse(f.name, useDirective|useRoute|useTarget)) {
			pol |= ragel.FastScalarSlash
		}
	}
	return pol
}

func likelyFastScalarHint(raw []byte, pol ragel.FastScalarPolicy) bool {
	n := len(raw)
	if pol == 0 {
		return false
	}
	if n == 0 {
		return pol&ragel.FastScalarEmpty != 0
	}
	b0, bn := raw[0], raw[n-1]
	if n > 64 {
		if pol&ragel.FastScalarHexDigest != 0 && n <= 4096 &&
			((b0 >= '0' && b0 <= '9') || ((b0|32) >= 'a' && (b0|32) <= 'f')) &&
			((bn >= '0' && bn <= '9') || ((bn|32) >= 'a' && (bn|32) <= 'f')) {
			return true
		}
		if pol&ragel.FastScalarQuotedHex != 0 && n <= 96 && bn == '"' && (b0 == '"' || b0 == 'W') {
			return true
		}
		return false
	}
	if n == 1 && b0 == '/' && pol&ragel.FastScalarSlash != 0 {
		return true
	}
	if pol&ragel.FastScalarBoolNull != 0 &&
		((n == 4 && ((b0 == 't' && bn == 'e') || (b0 == 'n' && bn == 'l'))) || (n == 5 && b0 == 'f' && bn == 'e')) {
		return true
	}
	if pol&(ragel.FastScalarUnsignedInt|ragel.FastScalarSignedInt|ragel.FastScalarDecimal) != 0 && n <= 24 &&
		((b0 >= '0' && b0 <= '9') || (b0 == '-' && n >= 2)) && (bn >= '0' && bn <= '9') {
		return true
	}
	if pol&ragel.FastScalarUUID != 0 && n == 36 && raw[8] == '-' && raw[23] == '-' {
		return true
	}
	if pol&ragel.FastScalarHexDigest != 0 && n >= 8 &&
		((b0 >= '0' && b0 <= '9') || ((b0|32) >= 'a' && (b0|32) <= 'f')) &&
		((bn >= '0' && bn <= '9') || ((bn|32) >= 'a' && (bn|32) <= 'f')) {
		return true
	}
	if pol&ragel.FastScalarDateTime != 0 && n >= 19 && n <= 35 &&
		((b0 >= '0' && b0 <= '9' && raw[4] == '-') || (n == 29 && raw[3] == ',' && raw[26] == 'G')) {
		return true
	}
	if pol&ragel.FastScalarQuotedHex != 0 && n >= 4 && bn == '"' && (b0 == '"' || b0 == 'W') {
		return true
	}
	if pol&ragel.FastScalarIdent != 0 && n <= 64 {
		lc0, lcn := b0|32, bn|32
		ok0 := (lc0 >= 'a' && lc0 <= 'z') || (b0 >= '0' && b0 <= '9') || b0 == '_' || b0 == '-'
		okN := (lcn >= 'a' && lcn <= 'z') || (bn >= '0' && bn <= '9') || bn == '_' || bn == '-'
		if ok0 && okN {
			return true
		}
	}
	return false
}

func (w *HTTPRegionWorkspace) bindFieldPlan(opts ragel.StreamOptions) error {
	if w.receiveFn == nil {
		w.receiveFn = w.receiveField
	}
	if w.dispatchFn == nil {
		w.dispatchFn = w.dispatchRegionOutput
	}
	if !w.context.screen || opts.MaxDecodeBytes != defaultHTTPScreenDecodeBytes ||
		opts.CompactLargeOffsets || opts.ContentMinBytes != 0 {
		return w.scanner.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, w.dispatchFn)
	}
	i := 0
	if opts.EnableSyntaxWindow {
		i |= 1
	}
	if w.deferRawSketch {
		i |= 2
	}
	if opts.LazySpectrum {
		i |= 4
	}
	plan := w.fieldPlans[i]
	if plan == nil {
		var err error
		plan, err = w.engine.prog.CompileRegionPlan(opts)
		if err != nil {
			return err
		}
		w.fieldPlans[i] = plan
	}
	return w.scanner.BeginOutputs(0, plan, ragel.RegionLimits{}, w.dispatchFn)
}

func (w *HTTPRegionWorkspace) roleSkipTable() *[ragel.MaxFieldRoles]uint64 {
	if w.roleSkips == nil && w.engine != nil {
		tbl := buildHTTPRoleSkipTable(&w.engine.subs)
		w.roleSkips = &tbl
	}
	return w.roleSkips
}

func (w *HTTPRegionWorkspace) windowRefocus(out ragel.RegionOutput) (relFrom, relTo, minWidth int, tighten bool, opts ragel.StreamOptions, ok bool) {
	n := out.Width()
	if !w.refocus || n == 0 {
		return
	}
	st := out.BorrowStats()
	if st == nil || st.BytesTotal != n {
		return
	}
	acts := out.Actions()
	e := w.engine
	plan := e.valuePlan()
	in := rankInput{nil, -1, out, st, acts, out.Literals(ragel.TrackRaw), out.Literals(ragel.TrackDecoded), out.Facts().Coordinates(), out.Facts().Narrowing(), false}
	var draft rankedProjection
	plan.open(&draft, &in, n, false)
	var ans documentAnswers
	if !draft.draft.context.empty() {
		ans = resolveDocumentAnswers(in.acts, plan.flags, plan.ids, draft.draft.context, st.HasDecoded)
	}
	plan.bind(&draft, &in, &w.embed.operators, ans)
	if !draft.draft.frame.allowsFocus() {
		return
	}
	sum := &draft.summary
	if !sum.inCodeFence && !st.HasFences && st.RawTrim.FirstByte == '<' {
		if end := scriptElementEnd(acts, ragel.TrackRaw, e.regs.scriptEnd, n, false); end > 0 && end < n {
			relFrom, relTo, minWidth, tighten, ok = 0, end, 1, false, true
		}
	}
	if !ok && sum.unfencedAtkScore >= 0.72 && sum.needleRelFrom >= 0 && sum.needleRelTo > sum.needleRelFrom {
		relFrom, relTo, minWidth, tighten, ok = int(sum.needleRelFrom), int(sum.needleRelTo), 8, true, true
	}
	if !ok {
		return
	}
	opts = ragel.StreamOptions{
		EnableInlineDecode:    draft.view.hasDecoded,
		MaxDecodeBytes:        8192,
		EnableBase64Peek:      draft.view.b64Len > 0,
		CollectMorphology:     true,
		RoleLUT:               &syntaxRoleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		EnableMorpheme:        true,
		SkipLegacyMaterialize: true,
		NarrowingText:         ghostNarrowText,
		NarrowingMask:         ghostNarrowMask,
	}
	if !tighten && relTo > 512 {
		opts.SkipSubMachines |= (uint64(1) << e.subs.uriRedir) | (uint64(1) << e.subs.shortShellTail)
	}
	return
}

func (w *HTTPRegionWorkspace) scan(message []byte) error {
	b := &w.frame.batch
	e := w.engine
	hasSyntaxPlan := (w.budget.dotQuote || w.budget.arguments) && w.structure == nil
	if hasSyntaxPlan {
		if w.proofPlan == nil {
			w.proofPlan = w.structurePlan
		}
		defer w.scanner.SetSyntaxPlan(nil)
		defer w.scanner.SetPerSlotSyntax(false)
	}
	applySyntaxPlan := func() error {
		if w.budget.fullTrackProof {
			return w.scanner.SetLexicalPlan(w.proofPlan)
		}
		return w.scanner.SetLocalFieldLexicalPlan(w.proofPlan)
	}
	lazySpec := w.delaySpectrum && !featureplan.Eager && w.audit.contentMin() == 0 && w.content.mode == ContentOff &&
		w.semantic == nil && w.structure == nil
	opts := ragel.StreamOptions{
		Trailing:              vecplan.ElementTail(),
		ContentMinBytes:       w.audit.contentMin(),
		CollectChainPositions: w.context.screen,
		CompactLargeOffsets:   w.budget.bulkField > 0,
		EnableSyntaxWindow:    w.collectWindows,
		EnableInlineDecode:    true, MaxDecodeBytes: w.decodeLimit(), EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true,
		EnableSketch12: true, EnableMorpheme: true, LazyMorpheme: true, LazySpectrum: lazySpec,
		SkipLegacyMaterialize: true,
		LazyEOFSubMachines:    (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog),
		RoleSkipSubMachines:   w.roleSkipTable(),
		FastIdentVetoMasks:    &httpFastIdentVetoMasks,
		FastPrefix4Veto:       &httpFastPrefix4Veto,
		NarrowingText:         ghostNarrowText, NarrowingMask: ghostNarrowMask,
	}
	opts.SkipSubMachines |= uint64(1) << e.subs.qualifiedLabel
	if w.content.mode == ContentOff {
		opts.SkipSubMachines |= (uint64(1) << e.subs.descriptorLiteral) | (uint64(1) << e.subs.quantityLabel)
	}
	// The shared budget was applied during framing, before growing storage.
	if w.content.mode == ContentDetailed {
		opts.ContentMinBytes = 1
	}
	// A header-cache miss needs a complete prefix only for its own
	// lane. Other observers can retain any candidate before ranking.
	nFields := len(w.frame.batch.slots)
	w.deferRawSketch = !lazySpec && w.delayKeys && (nFields >= 16 || w.budget.used > nFields*128) &&
		w.semantic == nil && w.structure == nil &&
		w.content.mode == ContentOff && !reuseHTTPValues
	if !w.deferRawSketch {
		opts.SkipSubMachines |= uint64(1) << e.subs.regionGrams
	}
	cache := w.headers.begin(w)
	w.batchStart, w.rankUntil = 0, 0
	canGroup := !featureplan.Eager && w.structure == nil && w.semantic == nil && !w.refocus &&
		w.audit.contentMin() == 0 && w.content.mode == ContentOff && w.sampling.active == 0
	readOnly := canGroup && w.probe == nil
	reuse := readOnly && !w.budget.arguments && !w.budget.dotQuote
	// Only one value cache is active. Scanner-owned sharing takes
	// precedence when built with both tags. A profile or a specialized
	// report may inspect decoder state even for zero-risk values.
	var memo *valueMemo
	if reuseNeutralValues && readOnly && !w.budget.arguments && w.budget.business == nil && !reuseHTTPValues && w.context.screen && w.values.filtering && w.collectWindows &&
		w.context.profile == nil && w.context.builder == nil && !w.context.telemetry.active && !w.context.securityReport.active &&
		len(b.rawSlices) >= 48 {
		if w.neutral == nil {
			w.neutral = new(valueMemo)
		}
		memo = w.neutral
		defer memo.reset()
	}
	useProjections := reuseHTTPValues && reuse && len(b.rawSlices) >= 48
	if useProjections {
		if w.sharedPrefixes == nil {
			w.sharedPrefixes = new(projectionTable)
		}
		w.sharedPrefixes.active = true
		w.sharedPrefixes.reused, w.sharedPrefixes.slotMask = 0, 0
		defer w.sharedPrefixes.end()
	}
	// The frame owns the bytes through Finish. Arena mode with optional
	// intra-arena sharing coalesces up to MaxArenaRegions unique fields per
	// single C99 call while delivering every occurrence in exact wire order.
	arenaReuse := readOnly && !reuseNeutralValues
	if readOnly && !reuseNeutralValues && !reuseHTTPValues && w.headers == nil {
		reuse = reuse || w.budget.business == nil
	}
	// A selection probe receives independent physical lanes, but observes
	// exactly the same logical runs and field admission as the detector.
	group := reuse || (canGroup && w.probe != nil && w.sparseActive &&
		(!w.budget.arguments && !w.budget.dotQuote || w.headers == nil && w.budget.business == nil))
	var mirrorEnd int
	started := false
	// Even a partial Begin must release leases on error.
	w.embed.islands.deliveryMissing = false
	defer w.scanner.Cancel()
	// Scalar projection owns a payload prefix. A queued value goes to
	// receiveField with a different vector and never uses this scratch.
	var v PVec2x
	var prior []byte
	var first, queued, batchFloor, preBatchedFields int
	extendedFastScalar := w.extendedScalarEnabled()
	allowRecurringHdr := cache == nil || cache.agentOnly
	noObserver := w.structure == nil && w.context.builder == nil && w.context.route == nil
	dl := w.decodeLimit()
	b.stats.BatchedFields, b.stats.PayloadBatches = 0, 0
	for i := 0; i < len(b.rawSlices); i++ {
		raw := b.rawSlices[i]
		var fastPol ragel.FastScalarPolicy
		var isFastHint bool
		if fm := &w.views.fields[i]; fm.rawWidth == 0 && len(raw) > 0 {
			f := &b.slots[i]
			fm.rawWidth = len(raw)
			fm.sameRawValue = len(f.value) > 0 && len(f.value) == len(raw) && &unsafeStrBytes(f.value)[0] == &raw[0]
			fm.prePairEq = fm.component == httpPair && len(raw) == len(f.name)+1+len(f.value) && len(f.name) > 0 && len(f.value) > 0 && raw[len(f.name)] == '='
		}
		if w.budget.fold.original != nil {
			if span := w.originalSpan(i); span.End > span.Start {
				m := &w.views.fields[i]
				m.preFoldedStart, m.preFoldedEnd = uint32(span.Start), uint32(span.End)
				goto enqueueC99
			}
		}
		if i < mirrorEnd {
			goto enqueueC99
		}
		if w.forceAllLamps && len(raw) > 0 && (b.slots[i].loc == LocQuery || b.slots[i].loc == LocBody) &&
			!w.views.fields[i].identifier && !w.views.fields[i].literal {
			goto enqueueC99
		}
		if id := w.views.fields[i].projectionID; id != 0 && w.canCommitProjection(i, &b.committed[id-1], dl) {
			w.views.fields[i].committedProjection = true
			goto enqueueC99
		}
		if w.sparseActive {
			fm := &w.views.fields[i]
			f := &b.slots[i]
			withinDecode := dl <= 0 || len(raw) <= dl
			if f.loc == LocHeader && f.name == "referer" && w.context.active && w.context.screen &&
				w.structure == nil && withinDecode && !isProxyTrustHeaderName(f.name) && fm.referencePage() {
				w.context.page = true
			}
			if extendedFastScalar && withinDecode && (cache == nil || f.loc == LocCookie || allowRecurringHdr || !recurringHeader(f.name)) {
				if entry, ok := w.fieldProtocolEntry(i, len(raw), allowRecurringHdr); ok {
					shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
					if f.loc == LocCookie {
						shape, fit = uint8(DimStructuredLike+1), 0.9
					} else if f.loc == LocHeader && w.collectGlobal && w.collectWindows {
						w.observeNeutralWindow(entry.window)
					}
					var detail *sparseProjection
					if w.needsSparseProjection(i) {
						var res sparseProjection
						res.value = entry.prefix
						if w.collectWindows {
							res.window = entry.window
						}
						detail = &res
					}
					w.commitZeroSignalValue(i, len(raw), shape, fit, nil, nil, detail)
					prior = nil
					continue
				}
			}
			cleanMeta := i >= w.rankUntil && len(raw) > 0 && withinDecode &&
				!fm.identifier && !fm.literal && (!w.context.active || fm.component == httpValueOnly) &&
				!(fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack || fm.dotQuote || fm.invalidEscapes != 0 || fm.terminalCommand || fm.filename || fm.fileContent || fm.boundEvent || fm.eventCandidate) &&
				!(fm.argument != 0 && !(fm.argument == ragel.SyntaxJSON && f.loc == LocBody && fm.container == httpJSON)) &&
				!(f.loc == LocPath && (f.name == "_protocol" || f.name == "_uri_path" || !b.wireIntegrity.simplePath()))
			if cleanMeta && !fm.binding(f.name).affectsValue() {
				// 1. B1 Minirehs CookieBatch facts (zero byte rescan on raw):
				if extendedFastScalar && f.loc == LocCookie && fm.argument == 0 && !fm.quotedRecord &&
					fm.wireForm&formChecked != 0 && len(raw) >= 5 && len(raw) <= 2048 && len(raw) == len(f.value) {
					cf := cookieFormFacts(fm.wireForm)
					if sh := fielddecision.CookieAdmission(len(raw), cf); sh == fielddecision.CookieIdentifier || sh == fielddecision.CookieMap {
						shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
						if sh == fielddecision.CookieMap {
							shape, fit = uint8(DimStructuredLike+1), 0.80
						}
						w.admitSparseScalar(i, raw, shape, fit, nil)
						prior = nil
						continue
					}
					if fm.cookieProjection != 0 && !cf.ContainsKey && fm.cookieHead&cookieplan.Serialization == 0 {
						exact := &w.views.cookieMask[fm.cookieProjection-1]
						var rm [4]uint64
						rm[0], rm[1] = exact[0], exact[1]
						foldPreScanMask(&rm)
						encSafe := fm.cookieHead&cookieplan.EscapeHead == 0 &&
							(!encodedScalarShape(len(raw), &rm) || fm.cookieHead.transferExcluded(len(raw), &rm))
						if len(raw) >= 6 && !maskHas(&rm, '%') && !maskHas(&rm, '.') && encSafe &&
							((maskHas(&rm, '~') || fm.cookieHead&cookieplan.TokenHead != 0) &&
								cookieTokenAlphabet(len(raw), &rm) && cookieTokenShape(len(raw), &rm, fm.wireForm, true) ||
								fm.dollarCookieMeta(len(raw), &rm)) {
							w.admitSparseScalar(i, raw, uint8(DimAlphaIdentPurity+1), 0.22, nil)
							prior = nil
							continue
						}
					}
				}
				// 2. Minirehs compiled header grammars (User-Agent & Sec-CH-UA*, zero C99 scan):
				if extendedFastScalar && f.loc == LocHeader && w.structure == nil && !isProxyTrustHeaderName(f.name) &&
					fm.argument == 0 && len(raw) == len(f.value) {
					if f.name == "user-agent" && len(raw) >= 24 && len(raw) <= 384 && raw[0] == 'M' && cache == nil {
						var rm [4]uint64
						var haveMask bool
						var win ragel.SyntaxWindow
						var obs *ragel.SyntaxWindow
						if w.collectGlobal && w.collectWindows {
							obs = &win
						}
						if fm.wireFacts(productForms, raw, &rm, &haveMask, obs) == 1 {
							w.observeNeutralWindow(win)
							shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
							if maskHas(&rm, ' ') {
								shape, fit = uint8(DimNaturalTextLike+1), 0.80
							}
							w.admitSparseScalar(i, raw, shape, fit, nil)
							prior = nil
							continue
						}
					} else if isSecCHUAHeaderName(f.name) && len(raw) >= 2 && len(raw) <= 256 &&
						(cache == nil || allowRecurringHdr) {
						if len(raw) == 2 && (string(raw) == `""` || string(raw) == "?0" || string(raw) == "?1") {
							if w.collectGlobal && w.collectWindows {
								w.observeNeutralWindow(httpFieldWindow(raw, nil))
							}
							w.admitSparseScalar(i, raw, uint8(DimAlphaIdentPurity+1), 0.22, nil)
							prior = nil
							continue
						}
						if len(raw) >= 4 && raw[0] == '"' && raw[len(raw)-1] == '"' {
							var rm [4]uint64
							var haveMask bool
							var win ragel.SyntaxWindow
							var obs *ragel.SyntaxWindow
							if w.collectGlobal && w.collectWindows {
								obs = &win
							}
							if fm.wireFacts(hintForms, raw, &rm, &haveMask, obs) == 1 {
								w.observeNeutralWindow(win)
								shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
								if maskHas(&rm, ' ') {
									shape, fit = uint8(DimNaturalTextLike+1), 0.80
								}
								w.admitSparseScalar(i, raw, shape, fit, nil)
								prior = nil
								continue
							}
						}
					}
				}
				// 3. Minirehs compiled WordPlan & HTTPWords.Simple (<=64B identifiers & <=48B clean words):
				if len(raw) <= 23 &&
					admitsIdentifier(raw, e, !noObserver) &&
					!(len(raw) >= 8 && fm.cleanTransferHint(raw)) &&
					!((f.loc == LocQuery || f.loc == LocBody) && len(raw) >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
					w.admitSparseScalar(i, raw, uint8(DimAlphaIdentPurity+1), 1, nil)
					prior = nil
					continue
				}
				if extendedFastScalar && noObserver && f.loc != LocPath &&
					(fm.argument == 0 || (fm.argument == ragel.SyntaxJSON && f.loc == LocBody && fm.container == httpJSON)) &&
					len(raw) >= 3 && len(raw) <= 48 &&
					!w.context.settings.observe(i) &&
					!(f.loc == LocHeader && (isProxyTrustHeaderName(f.name) || f.name == "authorization" || f.name == "proxy-authorization" || f.name == "host")) &&
					!((f.loc == LocQuery || f.loc == LocBody) && (fm.hasNameUse(f.name, useDirective|useRoute|useTarget) || len(f.name) >= 14 && fm.binding(f.name)&bindingBean != 0)) &&
					!((f.loc == LocQuery || f.loc == LocBody) && len(raw) >= 8 && mayHaveQueryBodyEncodedScalar(raw)) &&
					!(len(raw) >= 8 && fm.cleanTransferHint(raw)) &&
					!hasACEDPrefix(raw) && !hasCaseSensitiveB64Magic(raw) &&
					!(f.loc == LocCookie && len(raw) >= 3 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J') &&
					identCharIdxLUT[raw[0]] != 0 && identCharIdxLUT[raw[len(raw)-1]] != 0 {
					t := fieldplan.HTTPWords()
					if id := t.Simple.Lookup(raw); id != 0 {
						w.admitSparseScalar(i, raw, uint8(DimAlphaIdentPurity+1), httpWordFit(t, id), nil)
						prior = nil
						continue
					}
				}
			}
			fastPol = w.fastScalarPolicy(i, raw, extendedFastScalar, noObserver, dl)
			if cache != nil && f.loc == LocHeader && (f.name == "user-agent" || (!cache.agentOnly && recurringHeader(f.name))) {
				fastPol = 0
			}
			if fastPol != 0 {
				isFastHint = likelyFastScalarHint(raw, fastPol)
				if !fm.literal || isFastHint {
					goto enqueueC99
				}
			}
			if len(raw) > 0 && !(fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack || fm.literal ||
				fm.dotQuote || fm.invalidEscapes != 0 || fm.terminalCommand) {
				goto enqueueC99
			}
		}
		{
			var projection pendingSpectrum
			var pending *pendingSpectrum
			if w.delaySpectrum {
				pending = &projection
			}
			decimal := false
			cleanFast := false
			var fastWin ragel.SyntaxWindow
			fastNormBytes := 0
			atom, admission := w.scalarCandidates(i, raw, extendedFastScalar && len(raw) <= w.decodeLimit(), allowRecurringHdr, true)
			switch {
			case len(raw) == 0:
			case atom.admitted:
				decimal = atom.decimal()
				cleanFast = atom.kind != cleanNumber
				commitTerminal(&atom, &v, pending)
			case extendedFastScalar && len(raw) <= maxHTTPFastScalarBytes && len(raw) <= w.decodeLimit():
				if entry, ok := w.fieldProtocolEntry(i, len(raw), allowRecurringHdr); ok {
					if w.structure != nil {
						w.views.fields[i].fastScalar = true
					}
					if w.collectWindows {
						fastWin = entry.window
					}
					if w.sparseActive {
						if w.execution != nil {
							w.traceZero(i)
						}
						w.zeroSignalSkipped++
						w.zeroSignalBytes += len(raw)
					}
					w.observeFastScalar(i, raw, &entry.prefix, fastWin, nil, false, false)
					w.audit.fieldOutput(w, i, ragel.RegionOutput{}, &entry.prefix, nil, nil)
					continue
				}
				if fastKind := admission.kind; admission.strict {
					cleanFast = true
					admission.column.commit(fastKind, false, &v, pending)
					if w.collectWindows {
						fastWin = admission.column.window(v[DimSymbolDensity] != 0)
					}
					break
				}
				if admission.listed {
					cleanFast = true
					if count := admission.column.escapes; count > 0 {
						fastNormBytes = len(raw) - 2*count
						w.views.fields[i].layers = 1
						w.views.fields[i].unstable = false
					}
					admission.column.commit(cleanDotTilde, true, &v, pending)
					if w.collectWindows {
						fastWin = admission.column.window(true)
					}
					break
				}
				goto enqueueC99
			default:
				goto enqueueC99
			}
			// Distinguish a completed scalar projection from an observation
			// omitted by a syntax budget. A cache hit goes through consume.
			if w.structure != nil {
				w.views.fields[i].fastScalar = true
			}
			w.observeFastScalar(i, raw, &v, fastWin, pending, decimal, cleanFast)
			if fastNormBytes > 0 && w.trace != nil {
				w.trace[i].NormalizedBytes = fastNormBytes
			}
			w.audit.fieldOutput(w, i, ragel.RegionOutput{}, &v, nil, nil)
			clear(v[:Dim2xHasHTTPCtx])
			continue
		}
	enqueueC99:
		{
			var err error
			fm := &w.views.fields[i]
			fieldRole := w.prepareFieldRole(b.slots[i], fm, raw)
			needSyntax := hasSyntaxPlan && (fm.argument != 0 || fm.dotQuote || w.budget.business != nil)
			if hasSyntaxPlan && (fm.argument != 0 || fm.dotQuote) {
				isFastHint = false
			}
			if !started {
				if hasSyntaxPlan {
					if err = applySyntaxPlan(); err != nil {
						return err
					}
					w.scanner.SetPerSlotSyntax(true)
				}
				if err = w.beginFields(opts); err != nil {
					return err
				}

				w.scanner.EnableArena()
				if arenaReuse {
					w.scanner.ReuseUnobservedRegions()
				}
				started = true
			}
			if fm.committedProjection {
				prior = nil
				queued++
				if reuse && fm.repeatsProjection && w.views.fields[first].committedProjection && w.shareLaneFloor(first, i, batchFloor) {
					preBatchedFields++
					if queued%httpScanLanes == 0 {
						extra := w.extendCommittedRun(first, i, dl)
						preBatchedFields += extra
						i += extra
						batchFloor = i + 1
					}
					continue
				}
				first = i
				ok, e := w.scanner.PushCommitted(i)
				if e != nil {
					return e
				}
				if !ok {
					return errors.New("secvec: rejected committed projection")
				}
				if w.batchStart > i || queued%httpScanLanes == 0 {
					batchFloor = i + 1
				}
				continue
			}
			if isFastHint {
				prior = nil
			} else {
				queued++
				// Reject different final bytes cheaply, then verify full bytes and mode.
				if group && i >= mirrorEnd && len(raw) > 0 && len(raw) == len(prior) && prior[len(raw)-1] == raw[len(raw)-1] &&
					bytes.Equal(prior, raw) && w.shareLaneFloor(first, i, batchFloor) {
					full := queued%httpScanLanes == 0
					if full {
						w.extendRun(first, i, raw)
					}
					if reuse {
						preBatchedFields++
						if full {
							end := first + 1 + int(w.views.fields[first].copies) + int(w.views.fields[first].extraCopies)
							batchFloor = end
							prior = nil
							i = end - 1
						}
						continue
					}
					if full {
						// Extended members already passed the enqueue checks.
						mirrorEnd = i + 1 + int(w.views.fields[first].extraCopies)
						batchFloor = mirrorEnd
						prior = nil
					}
				} else {
					first, prior = i, raw
				}
			}
			pinned := false
			if cache != nil && cache.lookup(w, i, raw) {
				pinned = true
				raw = nil
			}
			if !pinned && !isFastHint && reuseNeutralValues && memo != nil && fm.preFoldedEnd == 0 {
				if reserve, hit := memo.lookup(w, i, raw); reserve {
					prior = nil
					if hit {
						pinned = true
						raw = nil
					}
				}
			}
			loc := b.slots[i].loc
			if !pinned && loc == LocCookie && len(raw) != 0 {
				span := locateField(message, raw, &b.slots[i], fm)
				start := -1
				if span.End > span.Start {
					start = span.Start
				}
				if err := w.scanner.OutputNext(ragel.RegionIdentity{Role: cookieOutputRole(fm), RawStart: start}, false); err != nil {
					return err
				}
			}
			if needSyntax {
				w.scanner.SetNextNeedSyntax()
			}
			if !pinned {
				w.scanner.SetNextFieldRole(fieldRole)
				// Both the regular and tail paths can consume syntax. Only the
				// confirmed parameter roles can request a grammar result.
				mapped := fm.preFoldedEnd > fm.preFoldedStart
				if mapped || w.context.screen && !fm.identifier && !fm.literal && (loc == LocQuery || loc == LocBody) {
					mode := fieldMode(loc, fm.container)
					if fm.textPair {
						mode = morpheme.ModeHTTPField
					}
					if err := subscribeIslandField(w.scanner, mode); err != nil {
						return err
					}
					if mapped {
						trace := &w.budget.fold
						if err := trace.original.SubscribePatched(w.scanner, int(fm.preFoldedStart)-trace.base, int(fm.preFoldedEnd)-trace.base, islandSource(fieldMode(loc, fm.container)), fm.sourcePatch); err != nil {
							return err
						}
					}
				}
				if isFastHint {
					w.scanner.SetNextFastScalar(fastPol)
				}
			}
			if pinned {
				_, err = w.scanner.PushCommitted(i)
			} else if w.context.screen && loc != LocPath && loc != LocCookie {
				if fm.quotedRecord && !w.legacyJSONStrings && loc == LocBody && fm.container == httpJSON &&
					fm.component == httpValueOnly && !fm.filename && !fm.literal && !fm.broken && !fm.conflict &&
					!fm.overflow && !fm.truncated && !fm.noTrack && !fm.identifier && len(raw) == len(b.slots[i].value) {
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
			if w.batchStart > i {
				batchFloor = i + 1
				prior = nil
			} else if !isFastHint && queued%httpScanLanes == 0 {
				batchFloor = i + 1
			}
		}
	}
	var err error
	if started {
		st, finishErr := w.scanner.Finish()
		nonFastScanned := st.Scanned - st.FastScalars
		totalNonFast := preBatchedFields + nonFastScanned
		b.stats.BatchedFields += totalNonFast
		if totalNonFast > 0 {
			b.stats.PayloadBatches = (totalNonFast+httpScanLanes-1)/httpScanLanes + b.stats.PayloadBatches
		}
		err = finishErr
	}
	b.stats.InputFields = len(b.slots)
	b.stats.PayloadBytes = w.budget.used
	if err == nil && w.embed.islands.deliveryMissing {
		return errors.New("secvec: missing subscribed field analysis")
	}
	return err
}

// Only apply the lexical linked-data adjustment if every raw and
// decoded hit names a scoped type label in the enclosing string.
func (m *httpFieldMeta) accountedTypes(s *ragel.StreamStats, a ragel.ActionFacts, id ragel.ChainID) bool {
	n := uint16(m.linkedTypes)
	if n == 0 || m.truncated || m.broken || m.conflict || m.residual || m.invalidEscapes != 0 {
		return false
	}
	return s.HasDecoded && cleanHTTPTextTracks(s) && s.URLEncBytes == 0 &&
		s.Backslashes == s.QuotesDouble && s.BytesTotal-s.NormLen == s.Backslashes &&
		a.Chain(ragel.TrackRaw, id).Hits == n && a.Chain(ragel.TrackDecoded, id).Hits == n
}

// Count logical lanes, including shared occurrences. Fast scalar
// observations do not consume lanes. Match RegionScanner's batch size.
const httpScanLanes = 8

// Form a run only while its first lane is still pending.
// They must use the same plus and string-decoding mode. There is no
// retained input, hash collision risk or reuse between requests.
func (w *HTTPRegionWorkspace) shareLane(head, i int) bool {
	return w.shareLaneFloor(head, i, w.batchStart)
}

func (w *HTTPRegionWorkspace) shareLaneFloor(head, i, floor int) bool {
	if head < floor {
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
	// A shared lane still publishes a receipt and vector per field.
	if loc == LocCookie {
		headEq := h.sameRawValue || head < len(b.rawSlices) && len(b.slots[head].value) == len(b.rawSlices[head]) && b.slots[head].value == string(b.rawSlices[head])
		itemEq := m.sameRawValue || i < len(b.rawSlices) && len(b.slots[i].value) == len(b.rawSlices[i]) && b.slots[i].value == string(b.rawSlices[i])
		return !h.broken && !m.broken && !h.truncated && !m.truncated &&
			!h.conflict && !m.conflict && !h.overflow && !m.overflow &&
			headEq && itemEq
	}
	if loc == LocBody && w.budget.fold.original != nil && (w.originalSpan(head).End != 0 || w.originalSpan(i).End != 0) {
		return false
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

// A routing or binding role keeps its whole group in ranking. The field
// names have independent projections even when all values are identical.
// Probes still visit every lane, so only a compacted scan advances past
// the group and consumes the remaining fields on the first callback.
func (w *HTTPRegionWorkspace) beginRun(first int, head *httpFieldMeta) {
	end := first + 1 + int(head.copies) + int(head.extraCopies)
	if w.sparseActive {
		b := &w.frame.batch
		if loc := b.slots[first].loc; loc == LocQuery || loc == LocBody {
			for j := first; j < end; j++ {
				m, name := &w.views.fields[j], b.slots[j].name
				if m.hasNameUse(name, useRoute|useTarget) || len(name) >= 14 && m.nameBinding&bindingBean != 0 {
					w.rankUntil = end
					break
				}
			}
		}
	}
	if w.probe != nil {
		head.copies, head.extraCopies = 0, 0
	} else {
		w.batchStart = end
	}
}

func (w *HTTPRegionWorkspace) extendedScalarEnabled() bool {
	return !disableExtendedFastScalar && w.context.screen &&
		(!w.values.active || w.values.filtering) &&
		w.semantic == nil &&
		w.audit.contentMin() == 0 &&
		!w.context.securityReport.active &&
		!w.context.telemetry.active &&
		w.context.builder == nil &&
		w.context.route == nil
}

func (w *HTTPRegionWorkspace) prepareSparsePrefixOutput(i int, out ragel.RegionOutput, st *ragel.StreamStats, result *sparseProjection) {
	out, st = w.projectRegionRank(i, out, st, false, nil, false, false)
	result.value = w.rankOutput.value
	w.embed.witness, w.embed.cv = w.rankOutput.witness, w.rankOutput.view
	if w.collectWindows {
		result.window = st.SyntaxWindow
	}
	if w.probe != nil {
		if rel, ok := out.Facts().Relation(); ok {
			result.relation = rel
		}
	}
}

func (w *HTTPRegionWorkspace) commitSparsePrefixOutput(i int, out ragel.RegionOutput, st *ragel.StreamStats, probe *headerProbe, shape uint8, fit float32) {
	var result sparseProjection
	var detail *sparseProjection
	if w.needsSparseProjection(i) {
		w.prepareSparsePrefixOutput(i, out, st, &result)
		detail = &result
	}
	w.commitZeroSignalValue(i, out.Width(), shape, fit, &out, st, detail)
	if probe != nil {
		probe.rememberZeroSignal(w, out.Width(), shape, fit, st, detail)
	}
}

// The pre-screening vector depends only on the value and decoder.
// Keep all field-specific evidence, screening, ranking, budgets and
// floating-point updates in the original order, in the same callback.
func (w *HTTPRegionWorkspace) observeRunOutput(first int, copies uint8, out ragel.RegionOutput, st *ragel.StreamStats, prefix *PVec2x, pending *pendingSpectrum) {
	m := &w.views.fields[first]
	end := first + int(copies) + 1
	w.observeSharedBatchOutput(first, end, true, out, st, prefix, pending)
	// Subsequent batches share a completed scan, but each value
	// retains its own location, metadata, trace, rank and admission.
	// Count each completed payload batch here instead of submitting
	// a batch of empty inputs to RegionScanner.
	for stop := end + int(m.extraCopies); end < stop; {
		next := min(stop, end+httpScanLanes)
		w.observeSharedBatchOutput(end, next, false, out, st, prefix, pending)
		w.frame.batch.stats.BatchedFields += next - end
		w.frame.batch.stats.PayloadBatches++
		end = next
	}
	m.extraCopies = 0
}

func (w *HTTPRegionWorkspace) observeSharedBatchOutput(start, end int, captured bool, out ragel.RegionOutput, st *ragel.StreamStats, prefix *PVec2x, pending *pendingSpectrum) {
	for i := start; i < end; i++ {
		effects := w.postCache.effects
		w.resetPostC99Cache(i)
		w.postCache.effects = effects
		// The lane and spelling are equal by construction. Rebind only
		// value facts. Role, labels and policy belong to this occurrence.
		if (!captured || i != start) && i > 0 {
			prev, next := &w.views.fields[i-1], &w.views.fields[i]
			w.shareValueFacts(prev, next)
		}
		if !captured || i != start {
			w.registerField(i)
		}
		v := *prefix
		var plan *pendingSpectrum
		if pending != nil {
			p := *pending
			plan = &p
		}
		w.observeOutput(i, out, &v, st, st.SyntaxWindow, plan, false, false)
	}
}

func (w *HTTPRegionWorkspace) inspectScalarTokenFastRaw(index int, loc ParamLocation, cleanNoEqPct bool, raw []byte) {
	if w.context.securityReport.active || w.context.telemetry.active {
		return
	}
	if (loc == LocQuery || loc == LocBody) && len(w.frame.batch.slots[index].name) >= 14 &&
		w.views.fields[index].binding(w.frame.batch.slots[index].name)&bindingBean != 0 {
		if tier := httpBehaviorTier(HTTPBehaviorDeserialization, HTTPBasisUnknown); tier > w.context.evidenceTier {
			w.context.evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorDeserialization, Track: ragel.TrackRaw, Index: index, Location: loc}
			w.context.evidenceTier = tier
		}
		return
	}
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
			if !cleanNoEqPct || m.cleanTransferHint(raw) {
				kind = w.fieldViews(m).encodedMasked(raw, nil).behavior()
			}
		}
		if kind == 0 && (loc == LocQuery || loc == LocBody) && m.component == httpValueOnly && len(raw) <= 1536 {
			token := w.scalarSpelling.subscriber.Facts()
			if token.Size != len(raw) {
				w.embed.islands.deliveryMissing = true
				return
			}
			mixed := mixedToken(token)
			if mixed {
				kind = tryDecodeBase64ExploitToken(raw)
			}
			if kind == 0 && (mixed || hexTransferSize(token.Size, token.First)) {
				w.observeScalarTransfer(index, m, token)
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

func (w *HTTPRegionWorkspace) observeFastScalar(index int, raw []byte, v *PVec2x, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal, cleanNoEqPct bool) {
	f := w.frame.batch.slots[index]
	m := &w.views.fields[index]
	if w.context.screen && w.context.evidence.Kind == 0 && (f.loc == LocHeader || f.loc == LocCookie) &&
		!w.context.securityReport.active && !w.context.telemetry.active {
		if m.terminalCommand && m.semanticValue() && len(raw) == len(f.value) {
			w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
		}
	}
	if w.context.screen && w.context.evidence.Kind == 0 &&
		(!decimal && !m.identifier || f.loc == LocPath && m.identifier) {
		w.inspectScalarTokenFastRaw(index, f.loc, cleanNoEqPct, raw)
	}
	var risk float32
	neutral := false
	if w.context.active && w.context.screen && risk < minHTTPValueRisk && !m.identifier && cleanNoEqPct {
		neutral = neutralFastScalarField(f, m, raw)
	}
	out := ragel.RegionOutput{}
	if slot := w.commitProjectedOutput(index, v, out, nil, window, pending, decimal, neutral, risk); slot >= 0 {
		w.values.observeRetainedOutput(slot, index, w, out, v, nil)
	}
	if w.context.active && w.context.securityReport.active && !m.identifier {
		w.context.securityReport.field(f, m, v, nil, ragel.ActionFacts{}, w.engine)
	}
	if w.execution != nil {
		w.traceObservedOutput(index, out, nil)
	}
}

func (w *HTTPRegionWorkspace) observeOutput(index int, out ragel.RegionOutput, v *PVec2x, st *ragel.StreamStats, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal, cleanNoEqPct bool) {
	f := w.frame.batch.slots[index]
	m := &w.views.fields[index]
	if w.context.screen && w.context.evidence.Kind == 0 && (f.loc == LocHeader || f.loc == LocCookie) &&
		!w.context.securityReport.active && !w.context.telemetry.active {
		if m.terminalCommand && m.semanticValue() && m.sameRawValue &&
			(st == nil || !st.HasFences && st.BytesTotal == m.rawWidth && st.NullBytes == 0) {
			w.recordFieldProof(index, f.loc, HTTPBehaviorCommand, ragel.TrackRaw)
		}
	}
	if w.context.screen && w.context.evidence.Kind == 0 && f.loc == LocPath && m.identifier &&
		!w.context.securityReport.active && !w.context.telemetry.active && m.prePathPeelBeh != 0 {
		kind := HTTPBehavior(m.prePathPeelBeh)
		if tier := httpBehaviorTier(kind, HTTPBasisUnknown); tier > w.context.evidenceTier {
			w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: ragel.TrackDecoded, Index: index, Location: LocPath}
			w.context.evidenceTier = tier
		}
	}
	if st != nil && w.context.screen && !m.identifier {
		acts := out.Actions()
		meta := m
		fastAlertTail := w.context.evidence.Kind != 0 &&
			!w.context.securityReport.active && !w.context.telemetry.active &&
			!w.values.shadowing && w.budget.business == nil && w.budget.source == nil &&
			w.families == nil && w.trace == nil && w.wireTrace == nil &&
			w.values.lazyRatios && w.budget.fold.original == nil &&
			w.islandDiag == nil && !w.forceAllLamps &&
			w.structure == nil && w.semantic == nil && w.probe == nil &&
			w.sampling.active == 0 && w.audit.contentMin() == 0
		if fastAlertTail {
			if w.needsTailLimit(out.Width(), f.loc, meta, st) {
				w.observeIsland(index, f, meta, out, st, v, nil)
			}
		} else {
			zeroEff := out.Meta().ZeroDecisionEffects
			morphClean := (w.embed.witness.ready && w.embed.witness.morphologyOnly) ||
				(maxParamSlotAttack(v) == 0 && v[DimPrimSSRFNetScheme] == 0 && v[Dim2xFormatProtoAnomaly] == 0 &&
					(zeroEff || w.cachedPostC99MorphCleanNoExecBoolOutput(index, out)))
			candMask := w.computeCandidateBehaviorMaskOutput(index, out, f, meta, st, acts, v, zeroEff, morphClean)
			var observed *morpheme.Workspace
			var explained int
			if (f.loc == LocQuery || f.loc == LocBody) && !morphClean {
				observed, explained = w.recordEvidence(index, f, meta, out, st, v)
			}
			if w.context.evidence.Kind == 0 && (candMask&candBehaviorAny) != 0 {
				w.captureBehaviorMasked(index, out, st, acts, v, explained == Dim2xFormatProtoAnomaly, candMask)
			}
			if explained != 0 {
				// The scalar role discharged the sole primitive. A derived
				// confirmation cannot survive after its parent disappears.
				v[explained], v[Dim2xMultiPrimConfirm] = 0, 0
			}
			if (candMask&candIslandAny) != 0 && !(w.postCache.index == index && w.postCache.postDestCleanURL) {
				w.observeIsland(index, f, meta, out, st, v, observed)
			}
			if meta.argument == ragel.SyntaxJSON {
				meta.encodedLabels = verifiedLabelsOutput(f, meta, out, st, v)
			}
			if f.loc == LocPath && w.context.retrieve && st.HasDecoded && !meta.truncated && st.URLEncBytes > 0 &&
				(w.budget.pathField == index+1 || f.name == "_uri_path") {
				if e, ok := out.Literals(ragel.TrackDecoded).Endings(vecplan.TargetEndings()); ok && e != 0 {
					w.context.recordFieldSignal(index, f.loc)
					w.context.flags |= HTTPExposureProbe
				}
			}
			if !morphClean && (meta.container == httpJSON || meta.container == httpForm) && !meta.truncated && !meta.broken && !meta.conflict && st.BytesTotal == len(f.value) {
				if v[Dim2xSubOpenRedirect] >= minHTTPValueRisk && verifiedOriginMessageOutput(f, meta, out, st, acts, w.engine, v) {
					v[Dim2xSubOpenRedirect], v[DimPrimSSRFNetScheme], v[Dim2xMultiPrimConfirm] = 0, 0, 0
				}
				w.screenPrimitives(v, st, acts)
			}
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
	neutral := false
	if w.context.active && w.context.screen && risk < minHTTPValueRisk && !m.identifier && st != nil {
		rawActs := out.Actions()
		neutral = neutralRankedShape(f.loc, len(f.value), m, st, risk) && (out.Meta().ZeroDecisionEffects || rawActs.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{})
	}
	if slot := w.commitProjectedOutput(index, v, out, st, window, pending, decimal, neutral, risk); slot >= 0 {
		w.values.observeRetainedOutput(slot, index, w, out, v, st)
	}
	if w.context.active && w.context.securityReport.active && !m.identifier {
		var acts ragel.ActionFacts
		if st != nil {
			acts = out.Actions()
		}
		w.context.securityReport.field(f, m, v, st, acts, w.engine)
	}
	if w.execution != nil {
		w.traceObservedOutput(index, out, st)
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

// On two ASCII tracks without other transformations, each
// ordinary %HH accounts for exactly two bytes of contraction. A raw
// encoded high byte would remain high or cause another transformation.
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

var httpB64TokenClass = ragel.Base64WordTags()

func (w *HTTPRegionWorkspace) fieldProtocolEntry(index, width int, allowRecurringHdr bool) (*httpConstHeaderEntry, bool) {
	f := &w.frame.batch.slots[index]
	m := &w.views.fields[index]
	if m.protocolID == 0 || width != len(f.value) {
		return nil, false
	}
	switch f.loc {
	case LocHeader:
		if m.container != httpOpaque || !allowRecurringHdr && width >= 8 && recurringHeader(f.name) {
			return nil, false
		}
	case LocCookie:
		if m.quotedRecord || m.binding(f.name).affectsValue() {
			return nil, false
		}
	default:
		return nil, false
	}
	if m.identifier || m.component != httpValueOnly || m.terminalCommand ||
		m.filename || m.fileContent || m.literal || m.dotQuote || m.argument != 0 ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.markdown || m.plainText ||
		m.invalidEscapes != 0 || w.context.settings.observe(index) {
		return nil, false
	}
	return protocolEntry(int(m.protocolID))
}

func hasACEDPrefix(b []byte) bool {
	return len(b) >= 4 && (b[0]|0x20) == 'a' && (b[1]|0x20) == 'c' && (b[2]|0x20) == 'e' && (b[3]|0x20) == 'd'
}

func hasCaseSensitiveB64Magic(seg []byte) bool {
	if len(seg) < 3 {
		return false
	}
	c0, c1, c2 := seg[0], seg[1], seg[2]
	switch c0 {
	case 'P':
		return c1 == 'D' || c1 == 'H' || c1 == 'C' || c1 == 'G' || c1 == 'K'
	case 'B':
		return c1 == 'A' && c2 == 'h'
	case 'U':
		return c1 == 'E' && c2 == 's'
	case 'T':
		return (c1 == 'V' && c2 == 'q') || (c1 == 'z' && c2 == 'o')
	case 'f':
		return c1 == '0' && c2 == 'V'
	case 'Y':
		return c1 == 'T' && c2 == 'o'
	case 'C':
		return c1 == 'z' && c2 == 'o'
	case '_':
		return c1 == 'w' && c2 == 'E'
	}
	return false
}

func httpFieldWindow(raw []byte, mask *[4]uint64) ragel.SyntaxWindow {
	win, _ := ragel.ObserveSyntax(raw, nil, mask)
	if mask != nil {
		foldPreScanMask(mask)
	}
	return win
}

func isSecCHUAHeaderName(name string) bool {
	switch name {
	case "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "sec-ch-ua-arch",
		"sec-ch-ua-bitness", "sec-ch-ua-model", "sec-ch-ua-platform-version",
		"sec-ch-ua-wow64", "sec-ch-ua-full-version", "sec-ch-ua-full-version-list",
		"sec-ch-ua-form-factors":
		return true
	default:
		return false
	}
}

func neutralFastScalarField(f httpParamRef, m *httpFieldMeta, raw []byte) bool {
	if m.risk != 0 || m.noTrack || m.overflow || m.filename ||
		(f.loc != LocQuery && f.loc != LocBody) || m.component != httpValueOnly ||
		len(raw) == 0 || len(raw) != len(f.value) {
		return false
	}
	return neutralScalarClass.Classify(raw) != 0
}
