//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/morpheme"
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
	execution                     []FieldExecution // optional, diagnostic workers only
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
	fastNormSlice                 []byte
	fast                          *ragel.FastASCIIScratch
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
	selection                     ragel.RegionSelection
	keptValues                    int
	worstValueScore               float32
	sparseActive                  bool
	zeroActiveRequest             bool
	forceAllLamps                 bool
	islandDiag                    *islandDiagSession
	zeroSignalValues              int
	zeroSignalSkipped             int
	zeroSignalBytes               int
	zeroSigPeaks                  [10]float32
	zeroSigSums                   [8]float32
	zeroAnchors                   [2]zeroSignalAnchor
	zeroAnchorN                   int
	zeroNameAnchor                int
	postCache                     postC99EvalCache
	projections                   fieldProjections
	prefixes                      [][88]float32
	late                          []retainedSpectrum
	out                           []HTTPRegion
	peak                          [5]float32
	preSkipDecBuf                 [4096]byte
}

func (w *HTTPRegionWorkspace) ensureFast() *ragel.FastASCIIScratch {
	if w.fast == nil {
		w.fast = new(ragel.FastASCIIScratch)
	}
	return w.fast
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
	w.keptValues = 0
	w.worstValueScore = float32(math.Inf(1))
	w.zeroSignalValues = 0
	w.zeroSignalSkipped = 0
	w.zeroSignalBytes = 0
	w.zeroSigPeaks = [10]float32{}
	w.zeroSigSums = [8]float32{}
	w.zeroAnchorN = 0
	w.zeroNameAnchor = -1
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
		(!w.omitKeySketch || cfg.Model != nil || w.sampling.active > 0 || w.probe != nil) {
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

func (w *HTTPRegionWorkspace) fieldViews(m *httpFieldMeta) *fieldProjections {
	if m != w.projections.meta {
		w.projections.reset()
		w.projections.meta = m
	}
	return &w.projections
}

func (w *HTTPRegionWorkspace) releaseInput() {
	w.projections.release()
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
			return w.scanner.SetTokenPlan(w.proofPlan)
		}
		return w.scanner.SetLocalFieldTokenPlan(w.proofPlan)
	}
	opts := ragel.StreamOptions{
		ContentMinBytes:       w.audit.contentMin(),
		CollectChainPositions: w.context.screen,
		CompactLargeOffsets:   w.budget.bulkField > 0,
		EnableSyntaxWindow:    w.collectWindows,
		EnableInlineDecode:    true, MaxDecodeBytes: w.decodeLimit(), EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true,
		EnableSketch12: true, EnableMorpheme: true, LazyMorpheme: true, SkipLegacyMaterialize: true,
		MinC99Bytes:     64,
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
	cache := w.headers.begin(w)
	w.batchStart = 0
	readOnly := !featureplan.Eager && w.structure == nil && w.semantic == nil && !w.refocus &&
		w.audit.contentMin() == 0 && w.content.mode == ContentOff && w.sampling.active == 0 && w.probe == nil
	reuse := readOnly && !w.budget.arguments && !w.budget.dotQuote
	// Only one value cache is active. The two-scratch variant takes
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
	var repeats httpRepeatPlan
	probeValues := reuseHTTPValues && reuse && len(b.rawSlices) >= 48
	if probeValues {
		defer w.clearHTTPRepeats()
	}
	// The frame owns the bytes through Finish. Share only the completed
	// payload scan. Every field still goes through consume with its own
	// name, position, context, ranking and evidence. Older scanners and
	// observers that can alter a lane keep independent scans.
	var adjacent, recurringHint bool
	if readOnly && !reuseNeutralValues && !reuseHTTPValues && w.headers == nil {
		adjacent, recurringHint = regionReuseHintsForScan(b.rawSlices, w.views.fields)
		if !adjacent {
			for k := 1; k < len(b.rawSlices); k++ {
				a, cur := b.rawSlices[k-1], b.rawSlices[k]
				if len(a) > 0 && len(a) == len(cur) && a[0] == cur[0] && a[len(a)-1] == cur[len(cur)-1] &&
					!w.views.fields[k-1].identifier && !w.views.fields[k].identifier && bytes.Equal(a, cur) {
					adjacent = true
					break
				}
			}
		}
		// A business binding can request a reducer by name. Otherwise
		// sameValueMode can exclude each private grammar before folding
		// a run, even when another field in the request needs one.
		if adjacent && w.budget.business == nil {
			reuse = true
		}
	}
	scannerMode := 0 // 0=stopped, 1=arena24(single-CGO super-batch), 2=batch8(L2-resident 8 lanes + scanShared)
	totalScanned := 0
	totalBatches := 0
	segmentedArena := false
	finishActiveScanner := func() error {
		if scannerMode == 0 {
			return nil
		}
		st, err := w.scanner.Finish()
		totalScanned += st.Scanned
		totalBatches += st.Batches
		scannerMode = 0
		return err
	}
	ensureScannerMode := func(_ bool) error {
		want := 2
		if scannerMode == want {
			return nil
		}
		if scannerMode != 0 {
			segmentedArena = true
			if err := finishActiveScanner(); err != nil {
				return err
			}
		}
		if hasSyntaxPlan {
			if err := applySyntaxPlan(); err != nil {
				return err
			}
			w.scanner.SetPerSlotSyntax(true)
		}
		if err := w.scanner.Begin(0, opts, ragel.RegionLimits{}, w.visit); err != nil {
			return err
		}
		if want == 1 {
			if !w.scanner.EnableArena() {
				want = 2
			}
		} else if recurringHint {
			if !w.scanner.ReuseUnobservedRegions() && reuse {
				w.scanner.ReuseEqualRegions()
			}
		}
		scannerMode = want
		return nil
	}
	var keys rollingGramKeys
	// Scalar projection owns a payload prefix. A queued value goes to
	// consume with a different vector and never uses this scratch.
	var v PVec2x
	var prior []byte
	var first, queued int
	var compacted bool
	extendedFastScalar := !disableExtendedFastScalar && w.context.screen &&
		(!w.values.active || w.values.filtering) &&
		w.semantic == nil &&
		w.audit.contentMin() == 0 &&
		!w.context.securityReport.active &&
		!w.context.telemetry.active &&
		w.context.builder == nil &&
		w.context.route == nil
	allowRecurringHdr := cache == nil || cache.agentOnly
	noObserver := w.structure == nil && w.context.builder == nil && w.context.route == nil
	dl := w.decodeLimit()
	b.stats.BatchedFields, b.stats.PayloadBatches = 0, 0
	for i := 0; i < len(b.rawSlices); i++ {
		raw := b.rawSlices[i]
		if w.forceAllLamps && len(raw) > 0 && (b.slots[i].loc == LocQuery || b.slots[i].loc == LocBody) &&
			!w.views.fields[i].identifier && !w.views.fields[i].literal {
			goto enqueueC99
		}
		if w.sparseActive {
			skipped, _ := w.trySkipPreC99ZeroSignal(i, raw, allowRecurringHdr, extendedFastScalar, noObserver, dl)
			if skipped {
				continue
			}
			fm := &w.views.fields[i]
			if len(raw) > 0 && !(fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack || fm.literal ||
				fm.dotQuote || fm.invalidEscapes != 0 || fm.terminalCommand) {
				goto enqueueC99
			}
		}
		{
			var projection pendingSpectrum
			var pending *pendingSpectrum
			canLazyScalar := w.delaySpectrum && !w.delayKeys
			if w.delaySpectrum {
				pending = &projection
				if canLazyScalar {
					projection.lazyRaw = raw
				} else if w.delayKeys && len(raw) >= 5 && len(raw) <= maxPendingDecimal {
					projection.grams = keys[:]
				}
			}
			decimal := false
			cleanFast := false
			var fastWin ragel.SyntaxWindow
			switch {
			case len(raw) == 0:
			case len(raw) <= 4 && projectDecimal(raw, &v):
				decimal = true
			case projection.grams != nil && raw[0]-'0' <= 9 && collectDecimalKeys(raw, &v, pending):
				decimal = true
			case len(raw) <= maxPendingDecimal && isStrictCleanNumericScalar(raw):
				decimal = raw[0] >= '0' && raw[0] <= '9'
				projectScalarCandidate(raw, cleanNumber, &v, pending)
			case len(raw) <= maxPendingScalar && isStrictCleanUUIDOrHex(raw):
				if w.delayKeys && projection.lazyRaw == nil {
					projection.grams = keys[:]
				}
				cleanFast = true
				projectScalarCandidate(raw, cleanHex, &v, pending)
			case len(raw) <= 23 && isStrictCleanAlphaIdent(raw, e):
				cleanFast = true
				projectScalarCandidate(raw, cleanIdent, &v, pending)
			case extendedFastScalar && len(raw) <= maxHTTPFastScalarBytes && len(raw) <= w.decodeLimit():
				if (len(raw) == 2 && (raw[0] == '{' && raw[1] == '}' || raw[0] == '[' && raw[1] == ']')) ||
					(len(raw) == 1 && raw[0] == '*') {
					if entry, ok := w.lookupHTTPConstContainer(i, raw); ok {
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
						w.observe(i, &entry.prefix, nil, fastWin, nil, false)
						w.audit.field(w, i, &entry.prefix, nil)
						continue
					}
				}
				if b.slots[i].loc == LocHeader {
					if entry, ok := w.lookupHTTPConstHeader(i, raw, allowRecurringHdr); ok {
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
						w.observe(i, &entry.prefix, nil, fastWin, nil, false)
						w.audit.field(w, i, &entry.prefix, nil)
						continue
					}
				}
				if fastKind, ok := w.isStrictCleanHTTPFastScalar(i, raw, allowRecurringHdr); ok {
					cleanFast = true
					if w.delayKeys && projection.lazyRaw == nil && len(raw) >= 5 {
						if len(raw) <= maxPendingScalar {
							projection.grams = keys[:]
						} else {
							projection.grams = w.ensureFast().PackedKeys[:(len(raw)+3)/4]
							projection.packedKeyBytes = uint16(len(raw))
						}
					}
					projectHTTPScalarCandidate(raw, fastKind, &v, pending)
					if w.collectWindows {
						fastWin = httpScalarSyntaxWindow(raw, v[DimSymbolDensity] != 0)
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
			w.observeWithMode(i, &v, nil, fastWin, pending, decimal, cleanFast)
			w.audit.field(w, i, &v, nil)
			clear(v[:Dim2xHasHTTPCtx])
			continue
		}
	enqueueC99:
		{
			var err error
			fm := &w.views.fields[i]
			needSyntax := hasSyntaxPlan && (fm.argument != 0 || fm.dotQuote || w.budget.business != nil)
			if err = ensureScannerMode(needSyntax); err != nil {
				return err
			}
			queued++
			// Empty values and scalars never reach the scanner. Reject
			// different final bytes cheaply, then verify the full bytes and mode.
			if scannerMode == 2 && reuse && len(raw) == len(prior) && prior[len(raw)-1] == raw[len(raw)-1] &&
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
			loc := b.slots[i].loc
			noMorph := loc == LocHeader || loc == LocCookie || loc == LocPath || fm.identifier
			if needSyntax {
				w.scanner.SetNextNeedSyntax()
			}
			if w.context.screen && loc != LocPath && loc != LocCookie {
				if fm.quotedRecord && !w.legacyJSONStrings && loc == LocBody && fm.container == httpJSON &&
					fm.component == httpValueOnly && !fm.filename && !fm.literal && !fm.broken && !fm.conflict &&
					!fm.overflow && !fm.truncated && !fm.noTrack && !fm.identifier && len(raw) == len(b.slots[i].value) {
					_, err = w.scanner.PushJSONString(i, raw)
				} else if noMorph {
					_, err = w.scanner.PushLiteralPlusNoMorpheme(i, raw)
				} else {
					_, err = w.scanner.PushLiteralPlus(i, raw)
				}
			} else if noMorph {
				_, err = w.scanner.PushNoMorpheme(i, raw)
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
		}
	}
	err := finishActiveScanner()
	if reuseHTTPValues && w.repeats != nil && w.repeats.err != nil {
		return w.repeats.err
	}
	b.stats.InputFields = len(b.slots)
	b.stats.PayloadBytes = w.budget.used
	b.stats.BatchedFields += totalScanned
	if segmentedArena && !compacted && !recurringHint {
		b.stats.PayloadBatches += (totalScanned + httpScanLanes - 1) / httpScanLanes
	} else {
		b.stats.PayloadBatches += totalBatches
	}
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

func regionReuseHintsForSparseScan(fields [][]byte, meta []httpFieldMeta, slots []httpParamRef) (adjacent, recurring bool) {
	if len(fields) < 3*httpScanLanes {
		return false, false
	}
	var recent [64]uint16
	checked := 0
	for i, raw := range fields {
		if i < len(meta) && (meta[i].identifier || meta[i].literal) {
			continue
		}
		if i < len(slots) && (slots[i].loc == LocHeader || slots[i].loc == LocCookie || slots[i].loc == LocPath) {
			continue
		}
		n := len(raw)
		if n < 4 || n > 1024 {
			continue
		}
		checked++
		var key int
		if n >= 8 {
			key = valueBucket(raw)
		} else {
			key = int(raw[0]*13 ^ raw[n/2]*29 ^ raw[n-1] ^ byte(n))
		}
		k := key & 63
		if j := int(recent[k]); j > 0 && bytes.Equal(fields[j-1], raw) {
			if j == i {
				adjacent = true
			}
			return adjacent, true
		}
		recent[k] = uint16(i + 1)
		if checked >= 40 {
			break
		}
	}
	return adjacent, false
}

func regionReuseHintsForScan(fields [][]byte, meta []httpFieldMeta) (adjacent, recurring bool) {
	const preview = 3 * httpScanLanes
	if len(fields) < preview {
		return false, false
	}
	var recent [64]uint8
	for i, raw := range fields[:preview] {
		if i < len(meta) && meta[i].identifier {
			continue
		}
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
	w.resetPostC99Cache(i)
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
		if w.sparseActive && entry.zeroSignal {
			f := w.frame.batch.slots[i]
			w.skipZeroSignalValue(i, entry.length, f.loc, f.name, entry.shape, entry.fit, false)
			return
		}
		var v PVec2x
		copy(v[:88], entry.prefix[:])
		w.observe(i, &v, nil, entry.window, nil, false)
		return
	}
	meta := &w.views.fields[i]
	w.embed.sc = sc
	if sc.Stats.ZeroSignalCertified {
		if sc.Stats.HasDecoded {
			meta.layers = 1
		}
	} else {
		w.captureLane(i, len(raw), sc)
	}
	if w.sparseActive && repeated == nil && slot < 0 {
		if meta.copies == 0 {
			if shape, fit, ok := w.trySkipPostC99ZeroSignal(i, raw); ok {
				if probe != nil {
					probe.rememberZeroSignal(w, len(raw), shape, fit)
				}
				return
			}
		} else if w.trySkipSharedPostC99ZeroSignalRun(i, meta.copies, sc) {
			meta.copies = 0
			return
		}
	}
	if sc.Stats.ZeroSignalCertified {
		_ = w.scanner.MaterializeCurrent(raw, sc)
		w.captureLane(i, len(raw), sc)
	}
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
	if w.execution != nil {
		w.traceLane(i, sc)
	}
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
		w.resetPostC99Cache(i)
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
	w.inspectScalarTokenFast(index, loc, false)
}

func (w *HTTPRegionWorkspace) inspectScalarTokenFast(index int, loc ParamLocation, cleanNoEqPct bool) {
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
			if !cleanNoEqPct || mayBeCleanEncodedScalar(raw) {
				kind = m.encodedRaw(raw).behavior()
			}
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

func (w *HTTPRegionWorkspace) observeScalar(index int, v *PVec2x, pending *pendingSpectrum, decimal, cleanNoEqPct bool) {
	w.observeWithMode(index, v, nil, ragel.SyntaxWindow{}, pending, decimal, cleanNoEqPct)
}

func (w *HTTPRegionWorkspace) observe(index int, v *PVec2x, st *ragel.StreamStats, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal bool) {
	w.observeWithMode(index, v, st, window, pending, decimal, false)
}

func (w *HTTPRegionWorkspace) observeWithMode(index int, v *PVec2x, st *ragel.StreamStats, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal, cleanNoEqPct bool) {
	w.observeWithModeCore(index, v, st, window, pending, decimal, cleanNoEqPct, false)
	if w.execution != nil {
		w.traceObserved(index, st)
	}
}

func (w *HTTPRegionWorkspace) observeWithModeCore(index int, v *PVec2x, st *ragel.StreamStats, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal, cleanNoEqPct, fastMorph bool) {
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
		(st == nil && !decimal && !w.views.fields[index].identifier || f.loc == LocPath && w.views.fields[index].identifier) {
		w.inspectScalarTokenFast(index, f.loc, cleanNoEqPct)
	}
	if st != nil && w.context.screen && !w.views.fields[index].identifier {
		meta := &w.views.fields[index]
		if fastMorph {
			if w.context.evidence.Kind == 0 {
				w.captureFastASCIIBehavior(index, w.fastNormSlice, st, v)
			}
			if f.loc == LocQuery || f.loc == LocBody {
				if !canSkipZeroSignalIsland(w, index, w.frame.batch.rawSlices[index], f, meta, st, true, maxParamSlotAttack(v) == 0 && v[DimPrimSSRFNetScheme] == 0) {
					savedSc := w.embed.sc
					w.embed.sc = nil
					w.observeIsland(index, f, meta, st, v, nil)
					w.embed.sc = savedSc
				}
			} else if f.loc == LocPath && w.context.retrieve && st.HasDecoded && !meta.truncated && st.URLEncBytes > 0 &&
				(w.budget.pathField == index+1 || f.name == "_uri_path") {
				path := w.fastNormSlice
				tail := path[max(0, len(path)-httpPrivateTailBytes):]
				if httpPrivateTarget(string(tail), len(tail)) {
					w.context.recordFieldSignal(index, f.loc)
					w.context.flags |= HTTPExposureProbe
				}
			}
		} else {
			fastAlertTail := w.context.evidence.Kind != 0 &&
				!w.context.securityReport.active && !w.context.telemetry.active &&
				!w.values.shadowing && w.budget.business == nil && w.budget.source == nil &&
				w.families == nil && w.trace == nil && w.wireTrace == nil &&
				w.values.lazyRatios && w.budget.fold.original == nil &&
				w.islandDiag == nil && !w.forceAllLamps &&
				w.structure == nil && w.semantic == nil && w.probe == nil &&
				w.sampling.active == 0 && w.audit.contentMin() == 0
			if fastAlertTail {
				raw := w.frame.batch.rawSlices[index]
				if !w.context.islandOverflow && w.context.evidence.Kind != HTTPBehaviorJSONParser &&
					(f.loc == LocQuery || f.loc == LocBody) && !meta.literal && st.ValidUTF8 &&
					len(raw) >= 16 && !fieldCannotOverflowStats(raw, f, meta, st, 0) {
					w.observeIsland(index, f, meta, st, v, nil)
				}
			} else {
				zeroEff := w.embed.sc.ZeroDecisionEffects()
				morphClean := (w.embed.witness.ready && w.embed.witness.morphologyOnly) ||
					(maxParamSlotAttack(v) == 0 && v[DimPrimSSRFNetScheme] == 0 && v[Dim2xFormatProtoAnomaly] == 0 &&
						(zeroEff || w.cachedPostC99MorphCleanNoExecBool(index, w.embed.sc)))
				candMask := w.computeCandidateBehaviorMask(index, f, meta, st, v, zeroEff, morphClean)
				var observed *morpheme.Workspace
				var explained int
				if (f.loc == LocQuery || f.loc == LocBody) && !morphClean {
					observed, explained = w.recordEvidence(index, f, meta, st, v)
				}
				if w.context.evidence.Kind == 0 && (candMask&candBehaviorAny) != 0 {
					w.captureBehaviorMasked(index, w.embed.sc, v, explained == Dim2xFormatProtoAnomaly, candMask)
				}
				if explained != 0 {
					// The scalar role discharged the sole primitive. A derived
					// confirmation cannot survive after its parent disappears.
					v[explained], v[Dim2xMultiPrimConfirm] = 0, 0
				}
				if (candMask&candIslandAny) != 0 && !(w.postCache.index == index && w.postCache.postDestCleanURL) {
					w.observeIsland(index, f, meta, st, v, observed)
				}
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
				if !morphClean && (meta.container == httpJSON || meta.container == httpForm) && !meta.truncated && !meta.broken && !meta.conflict && st.BytesTotal == len(f.value) {
					if v[Dim2xSubOpenRedirect] >= minHTTPValueRisk && verifiedOriginMessage(f, meta, w.embed.sc, w.engine, v) {
						v[Dim2xSubOpenRedirect], v[DimPrimSSRFNetScheme], v[Dim2xMultiPrimConfirm] = 0, 0, 0
					}
					w.screenPrimitives(v, w.embed.sc)
				}
			}
		}
	}
	// Only empty fields, clean scalars and cached projections
	// arrive without scan stats. Cache admission requires zero risk.
	// A pure morphology projection sets no primitive coordinates. Screening
	// only suppresses existing coordinates. All other scans use the final risk.
	var risk float32
	if st != nil && !fastMorph && !(w.embed.witness.ready && w.embed.witness.morphologyOnly) {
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
			!(st != nil && neutralRankedFieldStats(f, &w.views.fields[index], st, fastMorph, w.embed.sc) ||
				st == nil && cleanNoEqPct && neutralFastScalarField(f, &w.views.fields[index], w.frame.batch.rawSlices[index])) {
			w.context.unresolvedConflict = true
		}
		w.context.fieldAt(index, f, &w.views.fields[index], v, score, st)
		if w.context.securityReport.active {
			w.context.securityReport.field(f, &w.views.fields[index], v, st, w.embed.sc, w.engine)
		}
	}
	if w.probe != nil && w.collectGlobal {
		if w.probe.useDense {
			if decimal {
				w.probe.denseGlobal.observeDecimal(v)
			} else {
				w.probe.denseGlobal.observeSelected(v, f.loc, risk, httpRegionScore(v, risk), window, nil)
			}
		}
		w.probe.offer(index, score, risk, len(f.value), &w.views.fields[index], v, window)
	}
	slot, ok := w.top.Offer(index, score)
	if ok {
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
	}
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
	zeroEff := sc.ZeroDecisionEffects()
	if !zeroEff {
		if shape, full := eng.fieldEffects(sc, ragel.TrackRaw); shape || full {
			return false
		}
	}
	if eng.wordNeedsClassical(raw, sc) || (n >= 8 && (raw[0]|0x20) == 'a' && (raw[1]|0x20) == 'c' && (raw[2]|0x20) == 'e' && (raw[3]|0x20) == 'd') {
		absent := classicalPlan(checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth)
		if !zeroEff {
			absent = absentClassical(sc, ragel.TrackRaw, eng)
		}
		if cm, ok := trackLiterals(sc, ragel.TrackRaw, len(raw)).classicalField(raw, st.RawByteMask, true, absent); ok || cm != (classicalInspectMatch{}) {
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
	zeroEff := sc.ZeroDecisionEffects()
	var rawShape, full bool
	if !zeroEff {
		rawShape, full = eng.fieldEffects(sc, ragel.TrackRaw)
		if full || rawShape && sc.TrackHasAnyFlag(ragel.TrackRaw, &eng.textReject) {
			return false
		}
	}
	var decShape bool
	activeTr := ragel.TrackRaw
	var norm []byte
	if dec {
		// Binary density and unusual whitespace depend on the raw
		// spelling. Decoded ASCII controls still participate in the
		// normalized grammar, document checks and byte witnesses.
		m := &st.NormByteMask
		if (st.URLEncBytes < 3 && !st.QueryPlusDecoded) || st.NormLen == 0 || st.NormTrim.LastByte == '#' {
			return false
		}
		if m[2]|m[3]|(m[0]&1) != 0 && !w.completeLetterField(st, sc.NormBytes()) {
			return false
		}
		if !zeroEff {
			decShape, full = eng.fieldEffects(sc, ragel.TrackDecoded)
			if full || decShape && sc.TrackHasAnyFlag(ragel.TrackDecoded, &eng.textReject) {
				return false
			}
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
	if cm, ok := trackLiterals(sc, ragel.TrackRaw, len(raw)).classicalField(raw, st.RawByteMask, true, eng.fieldAbsent(sc, ragel.TrackRaw, rawShape)); ok || cm != (classicalInspectMatch{}) {
		return false
	}
	if dec {
		if cm, ok := trackLiterals(sc, ragel.TrackDecoded, len(norm)).classicalField(norm, st.NormByteMask, true, eng.fieldAbsent(sc, ragel.TrackDecoded, decShape)); ok || cm != (classicalInspectMatch{}) {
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

const (
	httpB64Upper byte = 1 << iota
	httpB64Other
	httpB64Punct
)

var httpB64TokenClass = func() (table [256]byte) {
	for i := range table {
		switch c := byte(i); {
		case c >= 'A' && c <= 'Z':
			table[i] = httpB64Upper
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			table[i] = httpB64Other
		case c == '-' || c == '_':
			table[i] = httpB64Other | httpB64Punct
		}
	}
	return
}()

var httpB64Quartet = func() (q [3][256]uint32) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := 0; i < len(alphabet); i++ {
		c := alphabet[i]
		if i >= 32 || i < 8 && i != 2 && i != 3 {
			q[0][c] = 1 << 8
		}
		if i&15 >= 8 || i&15 == 1 {
			q[1][c] = 1 << 16
		}
		if i&2 != 0 {
			q[2][c] = 1 << 24
		}
	}
	return
}()

var httpDecodedB64Class = func() (table [256]uint32) {
	for i := range table {
		if i >= 0x20 && i < 0x7f || i == '\n' || i == '\r' || i == '\t' {
			table[i] = 1
		}
	}
	for _, b := range []byte(" '\"<>()=;/:$") {
		table[b] |= 1 << 16
	}
	return
}()

func httpSegmentTriggersBase64Peek(seg []byte, classes byte) bool {
	if len(seg) > 680 {
		seg = seg[:680]
		classes = 0
		for _, c := range seg {
			classes |= httpB64TokenClass[c]
		}
		if classes&(httpB64Upper|httpB64Other) != (httpB64Upper | httpB64Other) {
			return false
		}
	}
	n := len(seg) * 3 / 4
	var counts uint32
	rem := seg
	for len(rem) >= 6 {
		counts += httpB64Quartet[0][rem[0]] | httpB64Quartet[1][rem[1]] | httpB64Quartet[2][rem[2]]
		rem = rem[4:]
	}
	plain := classes&httpB64Punct == 0
	limit := 7
	if plain {
		limit = 3
	}
	minNP := int(byte(counts>>8)) + int(byte(counts>>16)) + int(byte(counts>>24))
	if minNP*25 > n*limit && seg[0] != 'r' {
		return false
	}
	var decBuf [512]byte
	dn, err := base64.RawURLEncoding.Decode(decBuf[:], seg)
	if err != nil || dn < 4 {
		return false
	}
	if decBuf[0] == 0xac && decBuf[1] == 0xed {
		return true
	}
	var dCounts uint32
	for _, c := range decBuf[:dn] {
		dCounts += httpDecodedB64Class[c]
	}
	printable, hasSpaceOrOp := dCounts&0xffff, dCounts>>16 != 0
	minPrintable := 0.72
	if plain {
		minPrintable = 0.88
	}
	return float64(printable)/float64(dn) >= minPrintable && (!plain || hasSpaceOrOp)
}

type httpConstHeaderEntry struct {
	name   string
	raw    string
	prefix PVec2x
	window ragel.SyntaxWindow
	valid  bool
}

const (
	httpCleanWordSlots   = 1024
	httpConstHeaderSlots = 256
)

type httpFastScalarTables struct {
	fastASCIIReject    [ragel.FlagWords]uint64
	fastB64Reject      [ragel.FlagWords]uint64
	fastWordReject     [ragel.FlagWords]uint64
	fastKVWordReject   [ragel.FlagWords]uint64
	fastJSONWordReject [ragel.FlagWords]uint64
	fastURLWordReject  [ragel.FlagWords]uint64
	blockedRegsMask    [ragel.MaxRegs / 64]uint64
	blockedURLRegsMask [ragel.MaxRegs / 64]uint64
	words              *ragel.WordPlan
	baseReject         identRejectTable
	dotReject          identRejectTable
	cleanWords         [httpCleanWordSlots]string
	cleanDotWords      [httpCleanWordSlots]string
	constHeaders       [httpConstHeaderSlots]httpConstHeaderEntry
	emptyObj           httpConstHeaderEntry
	emptyArr           httpConstHeaderEntry
	starVal            httpConstHeaderEntry
}

var (
	httpFastScalarOnce sync.Once
	httpFastScalarData httpFastScalarTables
)

func httpCleanWordHash(b []byte) uint32 {
	var h uint32 = 2166136261
	for _, c := range b {
		h ^= uint32(c)
		h *= 16777619
	}
	return h
}

func httpConstHeaderHash(name string, raw []byte) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(name); i++ {
		h ^= uint32(name[i])
		h *= 16777619
	}
	h ^= ':'
	h *= 16777619
	for _, c := range raw {
		h ^= uint32(c)
		h *= 16777619
	}
	return h
}

func (t *httpFastScalarTables) isVerifiedCleanWord(raw []byte) bool {
	mask := uint32(httpCleanWordSlots - 1)
	slot := httpCleanWordHash(raw) & mask
	for step := uint32(0); step < 8; step++ {
		s := t.cleanWords[(slot+step)&mask]
		if s == "" {
			return false
		}
		if len(s) == len(raw) && string(raw) == s {
			return true
		}
	}
	return false
}

func (t *httpFastScalarTables) isVerifiedCleanDotWord(raw []byte) bool {
	mask := uint32(httpCleanWordSlots - 1)
	slot := httpCleanWordHash(raw) & mask
	for step := uint32(0); step < 8; step++ {
		s := t.cleanDotWords[(slot+step)&mask]
		if s == "" {
			return false
		}
		if len(s) == len(raw) && string(raw) == s {
			return true
		}
	}
	return false
}

func (t *httpFastScalarTables) lookupConstHeader(name string, raw []byte) (*httpConstHeaderEntry, bool) {
	mask := uint32(httpConstHeaderSlots - 1)
	slot := httpConstHeaderHash(name, raw) & mask
	for step := uint32(0); step < 8; step++ {
		e := &t.constHeaders[(slot+step)&mask]
		if !e.valid {
			return nil, false
		}
		if e.name == name && len(e.raw) == len(raw) && string(raw) == e.raw {
			return e, true
		}
	}
	return nil, false
}

func getHTTPFastScalarTables(e *payloadRulesEngine) *httpFastScalarTables {
	httpFastScalarOnce.Do(func() {
		t := &httpFastScalarData
		t.fastASCIIReject = buildFastASCIIRejectFlags(e)
		t.fastB64Reject = buildFastB64RejectFlags(e)
		setReg := func(dst *[ragel.MaxRegs / 64]uint64, id ragel.RegID) {
			if int(id) < ragel.MaxRegs {
				dst[id>>6] |= uint64(1) << (id & 63)
			}
		}
		for _, r := range [...]ragel.RegID{
			e.regs.activeMarkup,
			e.regs.attributeEnd,
			e.regs.obfSSRFRisk,
			e.regs.obfRedirRisk,
			e.regs.bareOpenRedirScore,
		} {
			setReg(&t.blockedRegsMask, r)
			setReg(&t.blockedURLRegsMask, r)
		}
		setReg(&t.blockedRegsMask, e.regs.uriAuthorityEnd)
		t.fastWordReject = e.wordReject
		if f := e.flags.httpExecutable; f>>6 < ragel.FlagWords {
			t.fastWordReject[f>>6] |= uint64(1) << (f & 63)
		}
		for _, id := range [...]ragel.FlagID{
			e.flags.classicalEncoded,
			e.flags.classicalObject,
			e.flags.classicalAuthority,
			e.flags.classicalMarkup,
			e.flags.classicalExpr,
			e.flags.redirEndpointCue,
		} {
			if id != 0 && id>>6 < ragel.FlagWords {
				t.fastWordReject[id>>6] &^= uint64(1) << (id & 63)
			}
		}
		t.fastKVWordReject = t.fastWordReject
		for _, id := range [...]ragel.FlagID{
			e.flags.morphFormKV,
			e.flags.morphSingleCleanKV,
		} {
			if id != 0 && id>>6 < ragel.FlagWords {
				t.fastKVWordReject[id>>6] &^= uint64(1) << (id & 63)
			}
		}
		t.fastJSONWordReject = t.fastASCIIReject
		for _, id := range [...]ragel.FlagID{
			e.flags.uriSchemeHTTP,
			e.flags.cleanSingleSlashPath,
			e.flags.publicDocConfigSlugURL,
			e.flags.morphFormKV,
			e.flags.morphSingleCleanKV,
		} {
			if id != 0 && id>>6 < ragel.FlagWords {
				t.fastJSONWordReject[id>>6] |= uint64(1) << (id & 63)
			}
		}
		t.fastURLWordReject = t.fastKVWordReject
		for _, id := range [...]ragel.FlagID{
			e.flags.uriSchemeStd6,
			e.flags.uriSchemeHTTP,
			e.flags.urlAuthCue,
			e.flags.uriPathLead,
			e.flags.cleanSingleSlashPath,
			e.flags.urlSchemePrefix,
			e.flags.cleanDangerRedirCandidate,
		} {
			if id != 0 && id>>6 < ragel.FlagWords {
				t.fastURLWordReject[id>>6] &^= uint64(1) << (id & 63)
			}
		}
		t.baseReject = e.identRejectPairs
		clear3 := func(tbl *identRejectTable, s string) {
			i0, i1, i2 := identCharIdxLUT[s[0]], identCharIdxLUT[s[1]], identCharIdxLUT[s[2]]
			if i0 != 0 && i1 != 0 && i2 != 0 {
				tbl[uint16(i0)*identStride+uint16(i1)] &^= 1 << i2
			}
		}
		mark3 := func(tbl *identRejectTable, s string) {
			if len(s) < 3 {
				return
			}
			i0, i1, i2 := identCharIdxLUT[s[0]], identCharIdxLUT[s[1]], identCharIdxLUT[s[2]]
			if i0 != 0 && i1 != 0 && i2 != 0 {
				tbl[uint16(i0)*identStride+uint16(i1)] |= 1 << i2
			}
		}
		// 285/213/017 originate solely from 2852039166, 2130706433, 0177.0.0.1,
		// and 017700000001, whose 4th digit is checked inline in the byte loop.
		clear3(&t.baseReject, "285")
		clear3(&t.baseReject, "213")
		clear3(&t.baseReject, "017")

		// Pure-ident ciLitGroupNoGate prefixes that can set a wordReject flag without '.'.
		for _, pfx := range [...]string{
			"var", "ip6", "bur", "int", "ssr", "id_", "aut", "kno", "sys",
			"__c", "__m", "__s", "__g", "__b", "__i", "_me", "all", "cyc", "lip", "fre", "pro",
			"log", "sig", "sso", "lin", "jum", "got", "ret", "lea", "ext", "for", "red",
			"con", "prn", "aux", "nul", "com", "lpt",
		} {
			mark3(&t.baseReject, pfx)
		}

		// Dotted gadget, OAST, config, and executable extension 3-grams applied when '.' is present.
		for _, pfx := range [...]string{
			"aes", "app", "arc", "ini", "cey", "oas", "exe", "com", "con", "pro",
			"inj", "dbm", "dns", "doc", "fre", "htt", "inf", "int", "jav", "loc", "met",
			"cnf", "ngi", "ntu", "pop", "org", "php", "pic", "pow", "pws", "run",
			"sys", "web", "win", "yam", "yml", "xml", "jso", "sel", "mod", "inn", "out",
			"cla", "clu", "svc", "bur", "mar", "bak", "old", "swp", "sav", "pem", "key",
			"env", "sql", "git", "ssh", "aws", "kub", "azu", "act", "bas", "zsh",
			"per", "rub", "cur", "wge", "pin", "nsl", "dig", "nca", "soc", "ech", "pri",
			"red", "evi", "att", "jsp", "asp", "ash", "pha", "pht", "cgi", "bat", "cmd",
			"dll", "vbs", "hta", "jar", "war", "svg", "htm", "xsl", "swf", "cfg", "tom",
			"crt", "pfx", "jks", "ori", "tmp", "tfv", "ust", "tar", "qos", "net", "fun",
		} {
			mark3(&t.dotReject, pfx)
		}

		t.words = compileHTTPWords(t)
		// Self-certify common benign words and constant RFC header values directly
		// against e.prog.ScanStream so every admitted entry is proven 0.0 ULP exact.
		sc, err := e.prog.NewScratch()
		if err != nil {
			return
		}
		defer sc.Close()
		opts := ragel.StreamOptions{
			CollectChainPositions: true,
			EnableSyntaxWindow:    true,
			EnableInlineDecode:    true,
			MaxDecodeBytes:        defaultHTTPScreenDecodeBytes,
			EnableBase64Peek:      true,
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			EnableMorpheme:        true,
			SkipLegacyMaterialize: true,
			SkipSubMachines:       (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams),
		}
		var tmpW HTTPRegionWorkspace
		tmpW.engine = e
		tmpW.embed.sc = sc

		wordSeeds := [...]string{
			"browser", "Windows", "macOS", "Linux", "Android", "iPhone", "Macintosh",
			"Chrome", "Safari", "Firefox", "Mozilla", "Unknown",
			"standard", "undefined", "Everyone", "delivery", "XMLHttpRequest",
			"product", "products", "productId", "product_id", "product_article_id",
			"storefront", "storefront-renderer", "consent", "performance", "consent_performance",
			"default", "application", "enabled", "disabled", "active", "inactive",
			"pending", "completed", "success", "failed", "error", "warning", "info", "debug",
			"created", "updated", "deleted", "published", "archived", "desktop", "mobile", "tablet",
			"session", "token", "refresh", "access", "client", "server", "version", "release",
			"production", "staging", "development", "category", "categories", "collection", "collections",
			"search", "filter", "sort", "order", "asc", "desc", "offset", "page", "limit", "count", "total",
			"currency", "country", "language", "locale", "timezone", "region", "channel", "platform",
			"source", "medium", "campaign", "customer", "account", "profile", "guest", "member", "anonymous",
			"boolean", "string", "number", "integer", "object", "array", "true", "false", "null", "none",
			"surface", "format", "internal", "status", "summary", "content", "message", "response", "request",
			"web", "direct", "stable", "missing", "next", "nextgen", "sales_channel",
			"OptanonAlertBoxClosed", "OptanonConsent", "QuantumMetricUserID", "QuantumMetricSessionID",
			"optimizelyEndUserId", "ConstructorioID_client_id", "_hjAbsoluteSessionInProgress",
			"PHPSESSID", "JSESSIONID", "startTimeUnixNano", "endTimeUnixNano", "traceId", "spanId",
			"withOfflineChannelContent", "product_list_sorted", "sortby_applied", "checkout_started",
			"performanceClient", "sdkPageView", "pageType", "TypeA", "touchpoint", "traceIdOfTheView",
			"the", "and", "for", "with", "from", "this", "that", "have", "will", "your",
			"more", "view", "home", "shop", "cart", "item", "items", "name", "type", "data",
			"time", "date", "user", "users", "list", "open", "close", "click", "store", "value",
			"codeVersion", "stringValue", "intValue", "boolValue", "doubleValue", "arrayValue", "kvlistValue",
			"increment", "decrement", "algolia", "clarity", "register", "collect", "attributes", "resource",
			"scopeSpans", "resourceSpans", "instrumentation", "telemetry", "sdkVersion", "serviceName",
			"environment", "deployment", "operation", "component", "hostname", "instance", "namespace",
			"container", "navigator", "document", "location", "referrer", "timestamp", "duration",
			"experiment", "variation", "treatment", "control", "impression", "conversion", "engagement",
			"interaction", "visibility", "viewport", "resolution", "orientation", "connection", "bandwidth",
		}
		tryAdmitWord := func(word string) {
			if len(word) < 3 || len(word) > 48 || word[0] == '-' || strings.Contains(word, "--") {
				return
			}
			raw := []byte(word)
			hasLetter := false
			for _, c := range raw {
				z := identCharIdxLUT[c]
				if z == 0 {
					return
				}
				if z <= 26 {
					hasLetter = true
				}
			}
			if !hasLetter || hasACEDPrefix(raw) || hasCaseSensitiveB64Magic(raw) || isShortCommandActionWord(raw) {
				return
			}
			if len(raw) >= 8 && (encodedScalar(raw).family != "" || tryDecodeBase64ExploitToken(raw) != 0 || peelURLPathBase64(raw) != 0) {
				return
			}
			if len(raw) >= 12 && findBase64DeserCandidateIdx(raw) >= 0 {
				return
			}
			if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
				return
			}
			st := &sc.Stats
			if st.HasDecoded || st.B64Len != 0 || st.BytesTotal != len(raw) || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 {
				return
			}
			if shape, full := e.fieldEffects(sc, ragel.TrackRaw); shape || full {
				return
			}
			if sc.TrackHasFlag(ragel.TrackRaw, e.flags.httpExecutable) || sc.TrackHasFlag(ragel.TrackRaw, e.flags.classicalMarkup) || e.wordNeedsClassical(raw, sc) {
				return
			}
			var vRef, vFast PVec2x
			if !tmpW.projectScannedWord(raw, &vRef, nil) || maxParamSlotAttack(&vRef) != 0 {
				return
			}
			projectHTTPScalarCandidate(raw, cleanIdent, &vFast, nil)
			for d := 0; d < 88; d++ {
				if math.Float32bits(vRef[d]) != math.Float32bits(vFast[d]) {
					return
				}
			}
			mask := uint32(httpCleanWordSlots - 1)
			slot := httpCleanWordHash(raw) & mask
			for step := uint32(0); step < 8; step++ {
				idx := (slot + step) & mask
				if t.cleanWords[idx] == word {
					return
				}
				if t.cleanWords[idx] == "" {
					t.cleanWords[idx] = word
					return
				}
			}
		}
		for _, w0 := range wordSeeds {
			tryAdmitWord(w0)
			tryAdmitWord(strings.ToLower(w0))
			tryAdmitWord(strings.ToUpper(w0))
		}

		dotWordSeeds := [...]string{
			"ASP.NET_SessionId", "__rtbh.lid", "__rtbh.uid", "_ce.clock_data", "_ce.clock_event",
			"scarab.profile", "client.language", "entity.type", "entity.hints",
			"root.entity.type", "root.entity.hints", "root.entity.id",
			"renderer.name", "renderer.custom-metric-tags",
			"algolia.USER.token", "u.clarity.ms", "c.clarity.ms", "s.clarity.ms",
		}
		for _, dw := range dotWordSeeds {
			if len(dw) < 4 || len(dw) > 48 || dw[0] == '.' || dw[0] == '-' || dw[len(dw)-1] == '.' || strings.Contains(dw, "..") || strings.Contains(dw, "--") {
				continue
			}
			raw := []byte(dw)
			if len(raw) >= 8 && (encodedScalar(raw).family != "" || tryDecodeBase64ExploitToken(raw) != 0) {
				continue
			}
			if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
				continue
			}
			st := &sc.Stats
			if st.HasDecoded || st.B64Len != 0 || st.BytesTotal != len(raw) || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 {
				continue
			}
			if shape, full := e.fieldEffects(sc, ragel.TrackRaw); shape || full {
				continue
			}
			if sc.TrackHasFlag(ragel.TrackRaw, e.flags.httpExecutable) || sc.TrackHasFlag(ragel.TrackRaw, e.flags.classicalMarkup) || e.wordNeedsClassical(raw, sc) {
				continue
			}
			var vRef, vFast PVec2x
			if !tmpW.projectScannedWord(raw, &vRef, nil) || maxParamSlotAttack(&vRef) != 0 {
				continue
			}
			projectHTTPScalarCandidate(raw, cleanDotTilde, &vFast, nil)
			okBits := true
			for d := 0; d < 88; d++ {
				if math.Float32bits(vRef[d]) != math.Float32bits(vFast[d]) {
					okBits = false
					break
				}
			}
			if !okBits {
				continue
			}
			mask := uint32(httpCleanWordSlots - 1)
			slot := httpCleanWordHash(raw) & mask
			for step := uint32(0); step < 8; step++ {
				idx := (slot + step) & mask
				if t.cleanDotWords[idx] == "" {
					t.cleanDotWords[idx] = dw
					break
				}
			}
		}

		initEmptyContainer := func(lit string, dst *httpConstHeaderEntry) {
			raw := []byte(lit)
			if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
				return
			}
			st := &sc.Stats
			if st.HasDecoded || st.NormLen != 0 || st.QueryPlusDecoded || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.BytesTotal != len(raw) {
				return
			}
			var vRef PVec2x
			if featureplan.Eager || !tmpW.projectScannedToken(raw, &vRef, nil) {
				var summary segmentSummary
				sp := SegmentSpan{Start: 0, End: len(raw), Kind: SegKindPlain}
				summarizePreScannedSegment(e, &tmpW.embed, raw, sp, 0, &summary)
				fullProjection.projectScannedSegment(e, &tmpW.embed, raw, raw, sp, SensitivityBalanced, st.LexUnclosedQuote, st.LexBracketImb, false, false, &summary, &vRef, nil)
				finalizeSingleSegmentGenre(&vRef, &summary, SensitivityBalanced)
			}
			if maxParamSlotAttack(&vRef) != 0 {
				return
			}
			dst.raw, dst.window, dst.valid = lit, st.SyntaxWindow, true
			copy(dst.prefix[:], vRef[:88])
		}
		initEmptyContainer("{}", &t.emptyObj)
		initEmptyContainer("[]", &t.emptyArr)
		initEmptyContainer("*", &t.starVal)

		constHdrSeeds := [...]struct{ name, val string }{
			{"sec-ch-ua-platform", `"Windows"`},
			{"sec-ch-ua-platform", `"macOS"`},
			{"sec-ch-ua-platform", `"Linux"`},
			{"sec-ch-ua-platform", `"Android"`},
			{"sec-ch-ua-platform", `"iOS"`},
			{"sec-ch-ua-platform", `"Chrome OS"`},
			{"sec-ch-ua-platform", `"Chromium OS"`},
			{"sec-ch-ua-platform", `"Unknown"`},
			{"sec-ch-ua-platform", `""`},
			{"sec-ch-ua-mobile", "?0"},
			{"sec-ch-ua-mobile", "?1"},
			{"priority", "u=0"}, {"priority", "u=1"}, {"priority", "u=2"}, {"priority", "u=3"},
			{"priority", "u=4"}, {"priority", "u=5"}, {"priority", "u=6"}, {"priority", "u=7"},
			{"priority", "u=0, i"}, {"priority", "u=1, i"}, {"priority", "u=2, i"}, {"priority", "u=3, i"},
			{"priority", "u=4, i"}, {"priority", "u=5, i"}, {"priority", "u=6, i"}, {"priority", "u=7, i"},
			{"priority", "i"},
			{"cache-control", "max-age=0"},
			{"cache-control", "no-cache"},
			{"cache-control", "no-store"},
			{"cache-control", "no-cache, no-store, must-revalidate"},
			{"cache-control", "no-cache, no-store"},
			{"accept-encoding", "gzip, deflate, br"},
			{"accept-encoding", "gzip, deflate, br, zstd"},
			{"accept-encoding", "gzip, deflate"},
			{"accept-encoding", "gzip"},
			{"accept", "*/*"},
			{"accept", "application/json"},
			{"accept", "application/json, text/plain, */*"},
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"},
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
			{"accept-language", "en-US,en;q=0.9"},
			{"accept-language", "en-US,en;q=0.5"},
			{"accept-language", "en-GB,en;q=0.9"},
			{"accept-language", "zh-CN,zh;q=0.9"},
			{"content-type", "application/json"},
			{"content-type", "application/json; charset=utf-8"},
			{"content-type", "application/json;charset=UTF-8"},
			{"content-type", "application/x-www-form-urlencoded"},
			{"content-type", "application/x-www-form-urlencoded; charset=UTF-8"},
			{"content-type", "text/plain;charset=UTF-8"},
			{"content-type", "text/plain; charset=utf-8"},
		}
		for _, h := range constHdrSeeds {
			raw := []byte(h.val)
			if len(raw) == 0 {
				continue
			}
			if len(raw) >= 8 && encodedScalar(raw).family != "" {
				continue
			}
			if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
				continue
			}
			st := &sc.Stats
			if st.HasDecoded || st.NormLen != 0 || st.QueryPlusDecoded || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.Freq['%'] != 0 || st.BytesTotal != len(raw) {
				continue
			}
			var vRef PVec2x
			if featureplan.Eager || !tmpW.projectScannedToken(raw, &vRef, nil) {
				var summary segmentSummary
				sp := SegmentSpan{Start: 0, End: len(raw), Kind: SegKindPlain}
				summarizePreScannedSegment(e, &tmpW.embed, raw, sp, 0, &summary)
				fullProjection.projectScannedSegment(e, &tmpW.embed, raw, raw, sp, SensitivityBalanced, st.LexUnclosedQuote, st.LexBracketImb, false, false, &summary, &vRef, nil)
				finalizeSingleSegmentGenre(&vRef, &summary, SensitivityBalanced)
			}
			if maxParamSlotAttack(&vRef) != 0 {
				continue
			}
			mask := uint32(httpConstHeaderSlots - 1)
			slot := httpConstHeaderHash(h.name, raw) & mask
			for step := uint32(0); step < 8; step++ {
				idx := (slot + step) & mask
				if !t.constHeaders[idx].valid {
					var entry httpConstHeaderEntry
					entry.name, entry.raw, entry.window, entry.valid = h.name, h.val, st.SyntaxWindow, true
					copy(entry.prefix[:], vRef[:88])
					t.constHeaders[idx] = entry
					break
				}
			}
		}
	})
	return &httpFastScalarData
}

func (w *HTTPRegionWorkspace) lookupHTTPConstContainer(index int, raw []byte) (*httpConstHeaderEntry, bool) {
	f := &w.frame.batch.slots[index]
	if f.loc != LocCookie || (len(raw) != 2 && len(raw) != 1) || len(raw) != len(f.value) {
		return nil, false
	}
	m := &w.views.fields[index]
	if m.identifier || m.component != httpValueOnly || m.quotedRecord || m.terminalCommand ||
		m.filename || m.fileContent || m.literal || m.dotQuote || m.argument != 0 ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.markdown || m.plainText ||
		m.invalidEscapes != 0 || w.context.settings.observe(index) || classicalKeyMayChangeView(f.name) {
		return nil, false
	}
	t := getHTTPFastScalarTables(w.engine)
	if len(raw) == 1 && raw[0] == '*' && t.starVal.valid {
		return &t.starVal, true
	}
	if len(raw) == 2 && raw[0] == '{' && raw[1] == '}' && t.emptyObj.valid {
		return &t.emptyObj, true
	}
	if len(raw) == 2 && raw[0] == '[' && raw[1] == ']' && t.emptyArr.valid {
		return &t.emptyArr, true
	}
	return nil, false
}

func isStrictCleanISOTimestamp(raw []byte) bool {
	n := len(raw)
	if n < 20 || n > 35 {
		return false
	}
	for i := 0; i < 19; i++ {
		c := raw[i]
		switch i {
		case 4, 7:
			if c != '-' {
				return false
			}
		case 10:
			if c != 'T' && c != 't' {
				return false
			}
		case 13, 16:
			if c != ':' {
				return false
			}
		default:
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	pos := 19
	if pos < n && raw[pos] == '.' {
		pos++
		fracStart := pos
		for pos < n && raw[pos] >= '0' && raw[pos] <= '9' {
			pos++
		}
		if pos == fracStart || pos-fracStart > 9 {
			return false
		}
	}
	if pos >= n {
		return false
	}
	if raw[pos] == 'Z' || raw[pos] == 'z' {
		return pos+1 == n
	}
	if raw[pos] == '-' {
		rem := raw[pos+1:]
		if len(rem) == 5 {
			return rem[0] >= '0' && rem[0] <= '9' && rem[1] >= '0' && rem[1] <= '9' &&
				rem[2] == ':' && rem[3] >= '0' && rem[3] <= '9' && rem[4] >= '0' && rem[4] <= '9'
		}
		if len(rem) == 4 {
			return rem[0] >= '0' && rem[0] <= '9' && rem[1] >= '0' && rem[1] <= '9' &&
				rem[2] >= '0' && rem[2] <= '9' && rem[3] >= '0' && rem[3] <= '9'
		}
	}
	return false
}

func (w *HTTPRegionWorkspace) lookupHTTPConstHeader(index int, raw []byte, allowRecurringHdr bool) (*httpConstHeaderEntry, bool) {
	f := &w.frame.batch.slots[index]
	if len(raw) != len(f.value) {
		return nil, false
	}
	switch f.name {
	case "sec-ch-ua-platform", "sec-ch-ua-mobile", "priority", "cache-control",
		"accept-encoding", "accept", "accept-language", "content-type":
	default:
		return nil, false
	}
	if !allowRecurringHdr && len(raw) >= 8 && recurringHeader(f.name) {
		return nil, false
	}
	m := &w.views.fields[index]
	if m.identifier || m.component != httpValueOnly || m.container != httpOpaque || m.terminalCommand ||
		m.filename || m.fileContent || m.literal || m.dotQuote || m.argument != 0 ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.markdown || m.plainText ||
		m.invalidEscapes != 0 || w.context.settings.observe(index) {
		return nil, false
	}
	return getHTTPFastScalarTables(w.engine).lookupConstHeader(f.name, raw)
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

func isShortCommandActionWord(b []byte) bool {
	switch len(b) {
	case 2:
		return eqFoldASCII(b, "id") || eqFoldASCII(b, "sh") || eqFoldASCII(b, "ls") || eqFoldASCII(b, "nc") ||
			eqFoldASCII(b, "cp") || eqFoldASCII(b, "mv") || eqFoldASCII(b, "rm") || eqFoldASCII(b, "dd") || eqFoldASCII(b, "ps")
	case 3:
		return eqFoldASCII(b, "zsh") || eqFoldASCII(b, "php") || eqFoldASCII(b, "env") || eqFoldASCII(b, "pwd") || eqFoldASCII(b, "dig")
	case 4:
		return eqFoldASCII(b, "bash") || eqFoldASCII(b, "pwsh") || eqFoldASCII(b, "perl") || eqFoldASCII(b, "ruby") ||
			eqFoldASCII(b, "curl") || eqFoldASCII(b, "wget") || eqFoldASCII(b, "ping") || eqFoldASCII(b, "ncat") || eqFoldASCII(b, "echo")
	case 5:
		return eqFoldASCII(b, "uname") || eqFoldASCII(b, "socat")
	case 6:
		return eqFoldASCII(b, "python") || eqFoldASCII(b, "whoami") || eqFoldASCII(b, "getent") || eqFoldASCII(b, "printf")
	case 7:
		return eqFoldASCII(b, "netstat")
	case 8:
		return eqFoldASCII(b, "hostname") || eqFoldASCII(b, "ifconfig") || eqFoldASCII(b, "ipconfig") || eqFoldASCII(b, "nslookup")
	case 10:
		return eqFoldASCII(b, "powershell")
	}
	return false
}

func isBlockedIdentTail(tail []byte) bool {
	switch len(tail) {
	case 3:
		return eqFoldASCII(tail, "yml") || eqFoldASCII(tail, "ini") || eqFoldASCII(tail, "cnf") ||
			eqFoldASCII(tail, "cfg") || eqFoldASCII(tail, "xml") || eqFoldASCII(tail, "php") ||
			eqFoldASCII(tail, "env") || eqFoldASCII(tail, "key") || eqFoldASCII(tail, "pem") ||
			eqFoldASCII(tail, "sql") || eqFoldASCII(tail, "log") || eqFoldASCII(tail, "bak") ||
			eqFoldASCII(tail, "old") || eqFoldASCII(tail, "swp") || eqFoldASCII(tail, "sav") ||
			eqFoldASCII(tail, "com") || eqFoldASCII(tail, "net") || eqFoldASCII(tail, "org") ||
			eqFoldASCII(tail, "fun") || eqFoldASCII(tail, "pro") || eqFoldASCII(tail, "tld")
	case 4:
		return eqFoldASCII(tail, "yaml") || eqFoldASCII(tail, "json") || eqFoldASCII(tail, "conf") ||
			eqFoldASCII(tail, "save") || eqFoldASCII(tail, "toml") || eqFoldASCII(tail, "goog") ||
			eqFoldASCII(tail, "live") || eqFoldASCII(tail, "site")
	case 5:
		return eqFoldASCII(tail, "local")
	case 6:
		return eqFoldASCII(tail, "tfvars") || eqFoldASCII(tail, "google") || eqFoldASCII(tail, "online") || eqFoldASCII(tail, "sqlite")
	}
	return false
}

func isReservedIPFirstOctet(v int) bool {
	return v == 0 || v == 10 || v == 100 || v == 127 || v == 169 || v == 172 || v == 192 || v >= 224
}

func parseSmallDecimal(b []byte) int {
	v := 0
	for _, c := range b {
		v = v*10 + int(c-'0')
	}
	return v
}

var fastSyntaxWindowTable = func() (table [256]uint64) {
	for i := range table {
		b := byte(i)
		var x uint64
		switch b {
		case '\'', '"', 96:
			x = 1
		case '(', ')', '[', ']', '{', '}':
			x = 1 << 8
		case '%', '\\':
			x = 1 << 16
		case '<', '>', '|', '&', '$', ';', '=', '!', '+', '*', '^':
			x = 1 << 24
		case '/', ':', ',', '.', '?', '#':
			x = 1 << 32
		case ' ', '\t', '\r', '\n', '\v', '\f':
			x = 1 << 40
		default:
			if b < 32 || b == 127 {
				x = 1 << 48
			}
		}
		if b > 32 && b < 127 && !(b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z') {
			x |= 1 << 56
		}
		table[i] = x
	}
	return
}()

func httpScalarSyntaxWindow(raw []byte, hasSymbols bool) ragel.SyntaxWindow {
	n := len(raw)
	if n == 0 {
		return ragel.SyntaxWindow{}
	}
	if !hasSymbols {
		return ragel.SyntaxWindow{Start: 0, End: min(64, n)}
	}
	if n <= 64 {
		var cur uint64
		for _, b := range raw {
			cur += fastSyntaxWindowTable[b]
		}
		return ragel.SyntaxWindow{
			Start: 0, End: n,
			Quotes: uint8(cur), Brackets: uint8(cur >> 8), Escapes: uint8(cur >> 16),
			Operators: uint8(cur >> 24), Separators: uint8(cur >> 32), Spaces: uint8(cur >> 40),
			Controls: uint8(cur >> 48), Punctuation: uint8(cur >> 56),
		}
	}
	var prev, cur, best uint64
	var end int
	for i, b := range raw {
		cur += fastSyntaxWindowTable[b]
		if i&31 == 31 {
			if i >= 63 {
				w := prev + cur
				if end == 0 || w>>56 > best>>56 {
					best, end = w, i+1
				}
			}
			prev, cur = cur, 0
		}
	}
	if n&31 != 0 {
		w := prev + cur
		if end == 0 || w>>56 > best>>56 {
			best, end = w, n
		}
	}
	return ragel.SyntaxWindow{
		Start: max(0, ((end-1)/32-1)*32), End: end,
		Quotes: uint8(best), Brackets: uint8(best >> 8), Escapes: uint8(best >> 16),
		Operators: uint8(best >> 24), Separators: uint8(best >> 32), Spaces: uint8(best >> 40),
		Controls: uint8(best >> 48), Punctuation: uint8(best >> 56),
	}
}

func (w *HTTPRegionWorkspace) isStrictCleanHTTPFastScalar(index int, raw []byte, allowRecurringHdr bool) (scalarKind, bool) {
	n := len(raw)
	if n == 0 || n > maxHTTPFastScalarBytes {
		return 0, false
	}
	b := &w.frame.batch
	f := &b.slots[index]
	if f.loc == LocHeader {
		if f.name == "user-agent" || f.name == "referer" {
			return 0, false
		}
		if !allowRecurringHdr && n >= 8 && recurringHeader(f.name) {
			return 0, false
		}
	}
	c0, cn := raw[0], raw[n-1]
	if identCharIdxLUT[c0] == 0 || identCharIdxLUT[cn] == 0 || (c0 == '-' && n > 1) {
		return 0, false
	}
	if n >= 8 && !(n >= 20 && n <= 35 && c0 >= '1' && c0 <= '2' && raw[4] == '-') {
		for _, p := range [4]byte{raw[n>>2], raw[n>>1], raw[(3*n)>>2], raw[n-2]} {
			if identCharIdxLUT[p] == 0 && p != '.' && p != '~' {
				return 0, false
			}
		}
	}
	m := &w.views.fields[index]
	isValuelessCookie := !m.identifier && f.loc == LocCookie && m.component == httpNameOnly
	if (!m.identifier && m.component != httpValueOnly && !isValuelessCookie) || (m.identifier && m.component != httpNameOnly) ||
		m.filename || m.fileContent || m.literal || m.dotQuote ||
		(m.argument != 0 && !(m.argument == ragel.SyntaxJSON && !m.identifier && m.container == httpJSON)) ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.markdown ||
		m.plainText || m.terminalCommand || m.invalidEscapes != 0 ||
		((!m.identifier && !isValuelessCookie && n != len(f.value)) || ((m.identifier || isValuelessCookie) && n != len(f.name))) ||
		w.context.settings.observe(index) {
		return 0, false
	}
	if m.identifier {
		if hasPrototypePollutionPath(f.name) || hasBeanOrBracketPrototypePath(f.name) {
			return 0, false
		}
	} else if classicalKeyMayChangeView(f.name) {
		return 0, false
	}
	if n == 1 && c0 == '-' {
		return cleanDotTilde, true
	}
	if !m.identifier && n >= 20 && n <= 35 && c0 >= '1' && c0 <= '2' && raw[4] == '-' && isStrictCleanISOTimestamp(raw) {
		return cleanTimestamp, true
	}
	if n >= 8 {
		if c0 == 'P' && (raw[1] == 'D' || raw[1] == 'H' || raw[1] == 'C' || raw[1] == 'G' || raw[1] == 'K') {
			return 0, false
		}
		if (c0&0x0f) == 8 && hasRFC1950ZlibHeader(raw) {
			return 0, false
		}
		if n >= 28 && cn == 'B' && hasPharFooterMarker(raw) {
			return 0, false
		}
	}
	allowTilde := f.loc == LocCookie && !m.identifier
	allowGeneralDot := (f.loc == LocCookie && !m.identifier) || (m.identifier && f.loc != LocPath)
	allowNumOrVerDot := !m.identifier && (f.loc == LocBody || f.loc == LocQuery || f.loc == LocHeader)

	tables := getHTTPFastScalarTables(w.engine)
	least := uint8(255)
	hasDigit := false
	allDigits := true
	allDigitsOrDot := true
	dotCount := 0
	hasTilde := false
	firstDotPos := -1
	lastDotPos := -1
	maxSegLen := 0
	hasLeadingZeroMultiDigitSeg := false
	hundredSegRun := 0
	anySegReject := false
	segStart, segLen := 0, 0
	segAllDigits := true
	var segClasses byte
	var segBaseReject, segDotReject bool
	var x, y uint8
	var prevChar byte
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '.' || c == '~' {
			if segLen == 0 {
				return 0, false
			}
			if c == '~' {
				if !allowTilde {
					return 0, false
				}
				hasTilde = true
				allDigitsOrDot = false
			} else {
				if !allowGeneralDot && !allowNumOrVerDot {
					return 0, false
				}
				if dotCount == 0 {
					firstDotPos = i
				}
				dotCount++
				lastDotPos = i
			}
			seg := raw[segStart:i]
			if segLen > maxSegLen {
				maxSegLen = segLen
			}
			if segAllDigits {
				if segLen > 1 && seg[0] == '0' {
					hasLeadingZeroMultiDigitSeg = true
				}
				if segLen == 3 && seg[0] == '2' && seg[1] == '5' && seg[2] == '4' {
					return 0, false
				}
				if segLen == 3 && seg[0] == '1' && seg[1] == '0' && seg[2] == '0' {
					hundredSegRun++
					if hundredSegRun >= 2 {
						return 0, false
					}
				} else {
					hundredSegRun = 0
				}
			} else {
				hundredSegRun = 0
				if !(isStrictCleanUUIDOrHex(seg) && !hasACEDPrefix(seg)) {
					if hasCaseSensitiveB64Magic(seg) || (segLen >= 12 && findBase64DeserCandidateIdx(seg) >= 0) {
						return 0, false
					}
					if segBaseReject || segDotReject {
						anySegReject = true
					}
				}
			}
			if segLen >= 16 && (segLen > 680 || segLen%4 != 1) && segClasses&(httpB64Upper|httpB64Other) == (httpB64Upper|httpB64Other) &&
				(segClasses&httpB64Punct != 0 || segLen >= 24) {
				if httpSegmentTriggersBase64Peek(seg, segClasses) {
					return 0, false
				}
			}
			segStart, segLen = i+1, 0
			segAllDigits = true
			segClasses, x, y = 0, 0, 0
			segBaseReject, segDotReject = false, false
			allDigits = false
			prevChar = c
			continue
		}
		if c == '-' && prevChar == '-' {
			return 0, false
		}
		if prevChar == '0' && (c|0x20) == 'x' {
			return 0, false
		}
		z := identCharIdxLUT[c]
		if z == 0 {
			return 0, false
		}
		if z < least {
			least = z
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else {
			allDigits = false
			segAllDigits = false
			allDigitsOrDot = false
		}
		segClasses |= httpB64TokenClass[c]
		if segLen >= 3 {
			p3, p2, p1 := raw[i-3], raw[i-2], raw[i-1]
			if c >= '0' && c <= '9' {
				if (p3 == '2' && p2 == '8' && p1 == '5' && c == '2') ||
					(p3 == '2' && p2 == '1' && p1 == '3' && c == '0') ||
					(p3 == '0' && p2 == '1' && p1 == '7' && c == '7') {
					return 0, false
				}
			} else if (p3|0x20) == 'a' && (p2|0x20) == 'c' && (p1|0x20) == 'e' && (c|0x20) == 'd' {
				return 0, false
			}
		}
		if segLen >= 2 {
			idx := uint16(x)*identStride + uint16(y)
			bit := uint64(1) << (z & 63)
			if tables.baseReject[idx]&bit != 0 {
				segBaseReject = true
			}
			if tables.dotReject[idx]&bit != 0 {
				segDotReject = true
			}
		}
		x, y = y, z
		segLen++
		prevChar = c
	}
	if segLen == 0 {
		return 0, false
	}
	lastSeg := raw[segStart:n]
	if segLen > maxSegLen {
		maxSegLen = segLen
	}
	if segAllDigits && segLen > 1 && lastSeg[0] == '0' {
		hasLeadingZeroMultiDigitSeg = true
	}
	if segLen >= 16 && (segLen > 680 || segLen%4 != 1) && segClasses&(httpB64Upper|httpB64Other) == (httpB64Upper|httpB64Other) &&
		(segClasses&httpB64Punct != 0 || segLen >= 24) {
		if httpSegmentTriggersBase64Peek(lastSeg, segClasses) {
			return 0, false
		}
	}
	if dotCount == 0 && !hasTilde {
		if allDigits {
			if c0 == '0' && n > 1 {
				return 0, false
			}
			return cleanNumber, true
		}
		if least > 26 {
			if hasDigit && c0 != '-' {
				return cleanDotTilde, true
			}
			return 0, false
		}
		if isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw) {
			return cleanHex, true
		}
		if hasCaseSensitiveB64Magic(raw) || (n >= 3 && n <= 10 && isShortCommandActionWord(raw)) {
			return 0, false
		}
		if n >= 12 && findBase64DeserCandidateIdx(raw) >= 0 {
			return 0, false
		}
		if segBaseReject {
			if n >= 3 && n <= 48 && tables.isVerifiedCleanWord(raw) {
				return cleanIdent, true
			}
			return 0, false
		}
		return cleanIdent, true
	}

	// Dotted or tilde token validation.
	if dotCount >= 3 && n >= 9 && bytes.Contains(raw, []byte("127.0.0.1")) {
		return 0, false
	}
	if segAllDigits {
		if segLen == 3 && lastSeg[0] == '2' && lastSeg[1] == '5' && lastSeg[2] == '4' {
			return 0, false
		}
		if segLen == 3 && lastSeg[0] == '2' && lastSeg[1] == '0' && lastSeg[2] == '0' && hundredSegRun >= 2 {
			return 0, false
		}
	} else if !(isStrictCleanUUIDOrHex(lastSeg) && !hasACEDPrefix(lastSeg)) {
		if hasCaseSensitiveB64Magic(lastSeg) || (segLen >= 12 && findBase64DeserCandidateIdx(lastSeg) >= 0) {
			return 0, false
		}
		if segBaseReject || segDotReject {
			anySegReject = true
		}
	}
	if n >= 12 && findBase64DeserCandidateIdx(raw) >= 0 {
		return 0, false
	}
	if !hasTilde && n >= 4 && n <= 48 && tables.isVerifiedCleanDotWord(raw) {
		return cleanDotTilde, true
	}

	isDestField := func() bool {
		return isNavigationOrURLTarget(f.name) || routingKey([]byte(f.name)) || fetchKey(f.name) || passiveResourceKey(f.name)
	}

	isSafeSingleDotFloat := func() bool {
		if dotCount != 1 || hasTilde || !allDigitsOrDot {
			return false
		}
		seg0, seg1 := raw[:firstDotPos], raw[firstDotPos+1:]
		if len(seg0) > 1 && seg0[0] == '0' {
			return false
		}
		if len(seg0) >= 4 || len(seg1) >= 9 {
			return true
		}
		v0 := parseSmallDecimal(seg0)
		if v0 > 255 {
			return true
		}
		if v0 == 0 {
			allZeroFrac := true
			for _, dc := range seg1 {
				if dc != '0' {
					allZeroFrac = false
					break
				}
			}
			if allZeroFrac || isDestField() {
				return false
			}
			return true
		}
		if !isReservedIPFirstOctet(v0) && !isDestField() {
			return true
		}
		if (len(seg1) > 1 && seg1[0] == '0') || isReservedIPFirstOctet(v0) {
			return false
		}
		return !isDestField()
	}

	isSafeSemver := func() bool {
		if hasTilde || dotCount < 1 || dotCount > 3 || maxSegLen > 8 || n < 4 {
			return false
		}
		if (c0 == 'v' || c0 == 'V') && raw[1] >= '0' && raw[1] <= '9' {
			for i := 2; i < n; i++ {
				ch := raw[i]
				if ch != '.' && (ch < '0' || ch > '9') {
					return false
				}
			}
			return true
		}
		if !allDigitsOrDot || hasLeadingZeroMultiDigitSeg {
			return false
		}
		if dotCount == 2 {
			return !isDestField()
		}
		if dotCount == 3 {
			if maxSegLen >= 4 {
				return true
			}
			v0 := parseSmallDecimal(raw[:firstDotPos])
			return !isReservedIPFirstOctet(v0) && !isDestField()
		}
		return false
	}

	if dotCount > 0 && !allDigitsOrDot && f.loc != LocCookie && !m.identifier {
		if isDestField() && (sliceHasSuffixASCII(raw, ".local") || sliceHasSuffixASCII(raw, ".localhost") ||
			sliceHasSuffixASCII(raw, ".internal") || sliceHasSuffixASCII(raw, ".nip.io") ||
			sliceHasSuffixASCII(raw, ".sslip.io") || sliceHasSuffixASCII(raw, ".xip.io") ||
			sliceEqualASCII(raw, "metadata.goog")) {
			return 0, false
		}
		anySegReject = true
	}
	if !allowGeneralDot {
		if isSafeSingleDotFloat() || isSafeSemver() {
			if !anySegReject {
				return cleanDotTilde, true
			}
		} else if hasTilde || allDigitsOrDot || least > 26 || dotCount < 1 || n < 5 || isDestField() {
			return 0, false
		}
	}

	if least > 26 {
		if !allDigitsOrDot || hasTilde {
			return 0, false
		}
		if dotCount == 1 && isSafeSingleDotFloat() {
			return cleanDotTilde, true
		}
		if hasLeadingZeroMultiDigitSeg {
			return 0, false
		}
		if isSafeSingleDotFloat() || isSafeSemver() ||
			dotCount >= 4 ||
			(dotCount == 3 && maxSegLen >= 4) ||
			(dotCount == 2 && maxSegLen >= 6) ||
			(dotCount == 1 && (firstDotPos >= 4 || maxSegLen >= 9)) ||
			(n >= 16 && raw[0] == '1' && raw[1] == '.' && raw[2] == '1' && raw[3] == '.') {
			return cleanDotTilde, true
		}
		return 0, false
	}

	if isSafeSemver() {
		return cleanDotTilde, true
	}

	if dotCount > 0 {
		tail := raw[lastDotPos+1:]
		if isExecExt(tail) {
			return 0, false
		}
		tailDigitsOnly := true
		tailHasNonAlpha := false
		for i := 0; i < len(tail); i++ {
			tc := tail[i]
			if tc >= '0' && tc <= '9' {
				tailHasNonAlpha = true
			} else {
				tailDigitsOnly = false
				if tc == '-' || tc == '_' || tc == '~' {
					tailHasNonAlpha = true
				}
			}
		}
		if m.identifier {
			if !tailDigitsOnly && !((len(tail) >= 3 && !isBlockedIdentTail(tail)) || (len(tail) >= 2 && tailHasNonAlpha)) {
				return 0, false
			}
		} else {
			notBlockedTail := !isBlockedIdentTail(tail) &&
				!eqFoldASCII(tail, "class") && !eqFoldASCII(tail, "cloud") &&
				!eqFoldASCII(tail, "xhtml") && !eqFoldASCII(tail, "shtml") && !eqFoldASCII(tail, "phtml")
			allowMidWordTail := len(tail) >= 3 && notBlockedTail
			if !tailDigitsOnly && len(tail) < 8 && !allowMidWordTail &&
				!(tailHasNonAlpha && len(tail) >= 2 && !(len(tail) == 2 && (tail[1]|0x20) == 'z')) {
				return 0, false
			}
			if !tailDigitsOnly && !tailHasNonAlpha && len(tail) >= 3 && len(tail) < 5 {
				anySegReject = true
			}
		}
	}
	if anySegReject {
		return 0, false
	}
	return cleanDotTilde, true
}

func fastHexNibble(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	default:
		return -1
	}
}

// tryFastCleanDelimitedTelemetryScalar certifies in 1 pass that raw (5..256B)
// is a zero-risk telemetry scalar composed of clean [A-Za-z0-9_-] segments
// separated by '.', '~' (cookie only), '|' (cookie only), ',', ':' (after '_'
// or digits), or single-layer '%7C'/'%3A'/'%2C', writing its normalized view
// into normDst without heap allocations.
func (w *HTTPRegionWorkspace) tryFastCleanDelimitedTelemetryScalar(index int, raw, normDst []byte) ([]byte, int, float32, bool) {
	n := len(raw)
	if n < 5 || n > 768 {
		return nil, 0, 0, false
	}
	f := &w.frame.batch.slots[index]
	m := &w.views.fields[index]
	isJSONBody := f.loc == LocBody && m.container == httpJSON && m.quotedRecord && !w.legacyJSONStrings
	if f.loc != LocCookie && f.loc != LocQuery && !(f.loc == LocBody && m.container == httpForm) && !isJSONBody {
		return nil, 0, 0, false
	}
	c0, cn := raw[0], raw[n-1]
	leadPctJSON := false
	if !leadPctJSON && n > 384 {
		return nil, 0, 0, false
	}
	leadPctQuote := !leadPctJSON && f.loc == LocCookie && n >= 9 && n <= 192 &&
		c0 == '%' && raw[1] == '2' && raw[2] == '2' &&
		raw[n-3] == '%' && raw[n-2] == '2' && cn == '2' &&
		identCharIdxLUT[raw[3]] != 0 && raw[3] != '-' && identCharIdxLUT[raw[n-4]] != 0
	leadColon := !leadPctJSON && !leadPctQuote && f.loc == LocCookie && n >= 16 && c0 == ':' && identCharIdxLUT[raw[1]] != 0 && raw[1] != '-'
	trailColon := !leadPctJSON && !leadPctQuote && f.loc == LocCookie && n >= 16 && cn == ':' && identCharIdxLUT[raw[n-2]] != 0
	if !leadPctJSON && !leadPctQuote && ((!leadColon && (identCharIdxLUT[c0] == 0 || c0 == '-')) || (!trailColon && identCharIdxLUT[cn] == 0)) {
		return nil, 0, 0, false
	}
	if n >= 8 && !leadPctJSON {
		for _, p := range [4]byte{raw[n>>2], raw[n>>1], raw[(3*n)>>2], raw[n-2]} {
			if identCharIdxLUT[p] == 0 && p != '.' && p != '%' && p != ':' && p != ',' && p != '/' &&
				(f.loc != LocCookie || (p != '|' && p != '~' && p != '=' && p != '&')) {
				return nil, 0, 0, false
			}
		}
	}
	if m.identifier || m.component != httpValueOnly || m.filename || m.fileContent || m.literal || m.dotQuote ||
		(m.argument != 0 && !((isJSONBody || leadPctJSON) && m.argument == ragel.SyntaxJSON)) ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack ||
		m.markdown || m.plainText || m.terminalCommand || m.invalidEscapes != 0 || n != len(f.value) ||
		w.context.settings.observe(index) || classicalKeyMayChangeView(f.name) {
		return nil, 0, 0, false
	}
	// Exclude ISO timestamps (YYYY-MM-DDTHH:MM:SS) which trigger morphCleanTimestamp.
	if n >= 19 && raw[4] == '-' && raw[7] == '-' && (raw[10]|0x20) == 't' {
		return nil, 0, 0, false
	}
	allowPipe := f.loc == LocCookie
	allowTilde := f.loc == LocCookie
	allowKV := f.loc == LocCookie
	allowSingleSlash := f.loc == LocCookie || isJSONBody
	allowPct := !isJSONBody
	if f.loc != LocCookie {
		if isNavigationOrURLTarget(f.name) || routingKey([]byte(f.name)) || fetchKey(f.name) || passiveResourceKey(f.name) {
			return nil, 0, 0, false
		}
	}

	tables := getHTTPFastScalarTables(w.engine)
	if leadPctJSON {
		norm := normDst[:0]
		pctCount := 0
		var prevChar byte
		for i := 0; i < n; i++ {
			c := raw[i]
			if c == '%' {
				if i+2 >= n {
					return nil, 0, 0, false
				}
				h1, h2 := fastHexNibble(raw[i+1]), fastHexNibble(raw[i+2])
				if h1 < 0 || h2 < 0 {
					return nil, 0, 0, false
				}
				dec := byte(h1<<4 | h2)
				if dec != '{' && dec != '}' && dec != '"' && dec != ':' && dec != ',' && dec != '[' && dec != ']' {
					return nil, 0, 0, false
				}
				norm = append(norm, dec)
				pctCount++
				prevChar = raw[i+2]
				i += 2
				continue
			}
			if c == '{' || c == '}' || c == ':' || c == ',' || c == '[' || c == ']' {
				norm = append(norm, c)
				prevChar = c
				continue
			}
			if (identCharIdxLUT[c] == 0 && c != '.') || (c == '.' && prevChar == '.') || (c == '-' && prevChar == '-') || (prevChar == '0' && (c|0x20) == 'x') {
				return nil, 0, 0, false
			}
			norm = append(norm, asciiLowerLUT[c])
			prevChar = c
		}
		if !isStrictCleanFlatJSONCookie(norm, false) {
			return nil, 0, 0, false
		}
		if bytes.Contains(raw, []byte("eyJ")) || bytes.Contains(raw, []byte("rO0A")) || bytes.Contains(raw, []byte("gASV")) {
			return nil, 0, 0, false
		}
		e := w.engine
		fs := w.ensureFast()
		skipSubs := (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams)
		if !e.prog.VerifyNoChainTrackEffectsASCIIWithScratch(raw, uint8(ragel.TrackMaskRaw), false, &tables.fastWordReject, skipSubs, &tables.blockedRegsMask, fs) {
			return nil, 0, 0, false
		}
		if !e.prog.VerifyNoChainTrackEffectsASCIIWithScratch(norm, uint8(ragel.TrackMaskDecoded), false, &tables.fastJSONWordReject, skipSubs, &tables.blockedRegsMask, fs) {
			return nil, 0, 0, false
		}
		var decStruct float32
		if hasFastFlag(&fs.RawFlags, e.flags.morphStructJSONRich) {
			decStruct = 0.95
		} else if hasFastFlag(&fs.RawFlags, e.flags.morphStructJSONBare) {
			decStruct = 0.65
		}
		normAbsent := fastAbsentClassical(&fs.RawFlags, e, decStruct > 0)
		rawMask := computeBytePresenceMask(raw)
		if gm, ok := inspectGhostBitsMasked(raw, false, true, rawMask, len(raw)); ok || gm != (ghostBitsMatch{}) {
			return nil, 0, 0, false
		}
		if cm, ok := inspectClassicalField(raw, rawMask, true, fastAbsentClassical(&[ragel.FlagWords]uint64{}, e, false)); ok || cm != (classicalInspectMatch{}) {
			return nil, 0, 0, false
		}
		normMask := computeBytePresenceMask(norm)
		if cm, ok := inspectClassicalField(norm, normMask, true, normAbsent); ok || cm != (classicalInspectMatch{}) {
			return nil, 0, 0, false
		}
		return norm, pctCount, decStruct, true
	}
	norm := normDst[:0]
	pctCount := 0
	slashCount := 0
	colonCount := 0
	commaCount := 0
	hasDoubleColon := false
	eqCount := 0
	ampCount := 0
	hasDelim := leadColon || trailColon || leadPctQuote
	anySegReject := leadColon || trailColon || leadPctQuote
	startIdx := 0
	endIdx := n
	if leadPctQuote {
		norm = append(norm, '"')
		startIdx = 3
		endIdx = n - 3
		pctCount = 2
	} else {
		if leadColon {
			norm = append(norm, ':')
			startIdx = 1
		}
		if trailColon {
			endIdx = n - 1
		}
	}
	segStart := startIdx
	segLen := 0
	segAllDigits := true
	segHasUnderscore := false
	var segClasses byte
	var x, y uint8
	var prevChar byte
	prevSep := byte(0)
	if leadColon {
		prevSep = ':'
		prevChar = ':'
	}

	checkSegment := func(seg []byte, sep byte) bool {
		if segLen == 0 {
			if sep == ':' && prevSep == ':' && segStart > startIdx+1 {
				hasDoubleColon = true
				anySegReject = true
				return true
			}
			return false
		}
		if sep == ':' && !segAllDigits && !segHasUnderscore {
			anySegReject = true
		}
		if (sep == '|' || prevSep == '|') && segLen <= 10 && isShortCommandActionWord(seg) {
			return false
		}
		if prevSep == '.' {
			if isExecExt(seg) || isBlockedIdentTail(seg) ||
				eqFoldASCII(seg, "class") || eqFoldASCII(seg, "cloud") ||
				eqFoldASCII(seg, "xhtml") || eqFoldASCII(seg, "shtml") || eqFoldASCII(seg, "phtml") {
				return false
			}
			if !segAllDigits && segLen < 2 {
				return false
			}
			if !segAllDigits && segLen == 2 {
				anySegReject = true
			}
		}
		if segAllDigits {
			if segLen == 3 && seg[0] == '2' && seg[1] == '5' && seg[2] == '4' {
				return false
			}
		} else if !(isStrictCleanUUIDOrHex(seg) && !hasACEDPrefix(seg)) {
			if hasCaseSensitiveB64Magic(seg) || (segLen >= 12 && findBase64DeserCandidateIdx(seg) >= 0) {
				return false
			}
		}
		if segLen >= 16 && (segLen > 680 || segLen%4 != 1) && segClasses&(httpB64Upper|httpB64Other) == (httpB64Upper|httpB64Other) &&
			(segClasses&httpB64Punct != 0 || segLen >= 24) {
			if httpSegmentTriggersBase64Peek(seg, segClasses) {
				return false
			}
		}
		return true
	}

	for i := startIdx; i < endIdx; i++ {
		c := raw[i]
		if c == '%' {
			if !allowPct || i+2 >= endIdx {
				return nil, 0, 0, false
			}
			h1, h2 := fastHexNibble(raw[i+1]), fastHexNibble(raw[i+2])
			if h1 < 0 || h2 < 0 {
				return nil, 0, 0, false
			}
			dec := byte(h1<<4 | h2)
			if dec != '|' && dec != ':' && dec != ',' && dec != '/' && dec != '=' && dec != '&' {
				return nil, 0, 0, false
			}
			if dec == '|' && !allowPipe {
				return nil, 0, 0, false
			}
			if dec == '=' || dec == '&' {
				if !allowKV {
					return nil, 0, 0, false
				}
				if dec == '=' {
					eqCount++
				} else {
					ampCount++
				}
				anySegReject = true
			}
			if dec == ':' {
				colonCount++
			} else if dec == ',' {
				commaCount++
			}
			if dec == '/' {
				if !allowSingleSlash || slashCount >= 1 {
					return nil, 0, 0, false
				}
				slashCount++
			}
			if !checkSegment(raw[segStart:i], dec) {
				return nil, 0, 0, false
			}
			norm = append(norm, dec)
			pctCount++
			hasDelim = true
			prevSep = dec
			prevChar = raw[i+2]
			i += 2
			segStart, segLen = i+1, 0
			segAllDigits, segHasUnderscore = true, false
			segClasses, x, y = 0, 0, 0
			continue
		}
		if c == '.' || c == '~' || c == '|' || c == ':' || c == ',' || c == '/' || c == '=' || c == '&' {
			if c == '~' && !allowTilde {
				return nil, 0, 0, false
			}
			if c == '|' && !allowPipe {
				return nil, 0, 0, false
			}
			if c == '=' || c == '&' {
				if !allowKV {
					return nil, 0, 0, false
				}
				if c == '=' {
					eqCount++
				} else {
					ampCount++
				}
				anySegReject = true
			}
			if c == ':' {
				colonCount++
			} else if c == ',' {
				commaCount++
			}
			if c == '/' {
				if !allowSingleSlash || slashCount >= 1 {
					return nil, 0, 0, false
				}
				slashCount++
			}
			if c == '|' || c == ':' || c == ',' || c == '/' || c == '=' || c == '&' {
				hasDelim = true
			}
			if !checkSegment(raw[segStart:i], c) {
				return nil, 0, 0, false
			}
			norm = append(norm, c)
			prevSep = c
			prevChar = c
			segStart, segLen = i+1, 0
			segAllDigits, segHasUnderscore = true, false
			segClasses, x, y = 0, 0, 0
			continue
		}
		if c == '-' && prevChar == '-' {
			return nil, 0, 0, false
		}
		if prevChar == '0' && (c|0x20) == 'x' {
			return nil, 0, 0, false
		}
		z := identCharIdxLUT[c]
		if z == 0 {
			return nil, 0, 0, false
		}
		if c == '_' {
			segHasUnderscore = true
		}
		if c < '0' || c > '9' {
			segAllDigits = false
		}
		segClasses |= httpB64TokenClass[c]
		if segLen >= 3 {
			p3, p2, p1 := raw[i-3], raw[i-2], raw[i-1]
			if c >= '0' && c <= '9' {
				if (p3 == '2' && p2 == '8' && p1 == '5' && c == '2') ||
					(p3 == '2' && p2 == '1' && p1 == '3' && c == '0') ||
					(p3 == '0' && p2 == '1' && p1 == '7' && c == '7') {
					if segLen == 3 {
						return nil, 0, 0, false
					}
					anySegReject = true
				}
			} else if (p3|0x20) == 'a' && (p2|0x20) == 'c' && (p1|0x20) == 'e' && (c|0x20) == 'd' {
				return nil, 0, 0, false
			}
		}
		if segLen >= 2 {
			idx := uint16(x)*identStride + uint16(y)
			bit := uint64(1) << (z & 63)
			if (tables.baseReject[idx]|tables.dotReject[idx])&bit != 0 {
				anySegReject = true
			}
		}
		norm = append(norm, asciiLowerLUT[c])
		x, y = y, z
		segLen++
		prevChar = c
	}
	if !hasDelim || !checkSegment(raw[segStart:endIdx], 0) {
		return nil, 0, 0, false
	}
	if f.loc != LocCookie && colonCount > 0 && commaCount == 0 && !hasDoubleColon {
		return nil, 0, 0, false
	}
	if trailColon {
		norm = append(norm, ':')
	} else if leadPctQuote {
		norm = append(norm, '"')
	}
	if len(norm) < 3 {
		return nil, 0, 0, false
	}
	if pctCount == 0 && n >= 12 && findBase64DeserCandidateIdx(raw) >= 0 {
		return nil, 0, 0, false
	}
	var structLike float32
	if anySegReject || slashCount > 0 || eqCount > 0 || ampCount > 0 {
		return nil, 0, 0, false
	}
	return norm, pctCount, structLike, true
}

func isSecCHUAHeaderName(name string) bool {
	switch name {
	case "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "sec-ch-ua-arch",
		"sec-ch-ua-model", "sec-ch-ua-full-version", "sec-ch-ua-full-version-list":
		return true
	default:
		return false
	}
}

func (w *HTTPRegionWorkspace) tryFastCleanBrowserHeaderScalar(index int, raw []byte, allowUserAgent, allowRecurringHdr bool) (maxNest, bracketImb, quotesDouble int, isSafeHTTPURL bool, structLike float32, ok bool) {
	f := &w.frame.batch.slots[index]
	isAccept := f.name == "accept" || f.name == "accept-language"
	isURLHdr := f.name == "referer" || f.name == "origin"
	if len(raw) != len(f.value) || (f.name != "user-agent" && !isSecCHUAHeaderName(f.name) && !isAccept && !isURLHdr) {
		return 0, 0, 0, false, 0, false
	}
	if len(raw) >= 8 && ((f.name == "user-agent" && !allowUserAgent) || (!allowRecurringHdr && recurringHeader(f.name))) {
		return 0, 0, 0, false, 0, false
	}
	m := &w.views.fields[index]
	if m.identifier || m.component != httpValueOnly || m.container != httpOpaque || m.terminalCommand ||
		m.filename || m.fileContent || m.literal || m.dotQuote || m.argument != 0 ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.markdown || m.plainText ||
		m.invalidEscapes != 0 || w.context.settings.observe(index) {
		return 0, 0, 0, false, 0, false
	}
	rawMask := computeBytePresenceMask(raw)
	if f.name == "user-agent" {
		if !isStrictCleanBrowserMozillaUA(raw, &rawMask) {
			return 0, 0, 0, false, 0, false
		}
		maxNest = 1
	} else if isAccept {
		if len(raw) < 4 || len(raw) > 384 || !m.acceptsNegotiation(f.name, raw, &rawMask, nil) {
			return 0, 0, 0, false, 0, false
		}
	} else if isURLHdr {
		if !isStrictCleanPublicHTTPURL(raw, &rawMask) || docCtxEOFCandidateASCII(raw, &rawMask) {
			return 0, 0, 0, false, 0, false
		}
		if raw[len(raw)-1] == '#' {
			return 0, 0, 0, false, 0, false
		}
		depth := 0
		for _, c := range raw {
			if c == '(' {
				depth++
				if depth > maxNest {
					maxNest = depth
				}
			} else if c == ')' {
				if depth > 0 {
					depth--
				} else {
					bracketImb++
				}
			}
		}
		bracketImb += depth
		e := w.engine
		fs := w.ensureFast()
		if e.prog.HasBase64PeekASCII(raw, fs) {
			return 0, 0, 0, false, 0, false
		}
		tables := getHTTPFastScalarTables(e)
		skipSubs := (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams)
		if !e.prog.VerifyNoChainTrackEffectsASCIIWithScratch(
			raw, uint8(ragel.TrackMaskRaw), true, &tables.fastURLWordReject, skipSubs, &tables.blockedURLRegsMask, fs,
		) {
			return 0, 0, 0, false, 0, false
		}
		if hasFastFlag(&fs.RawFlags, e.flags.morphFormKV) {
			structLike = 0.92
		} else if len(raw) >= 4 && len(raw) <= 96 && hasFastFlag(&fs.RawFlags, e.flags.morphSingleCleanKV) {
			structLike = 0.88
		}
		if gm, hit := inspectGhostBitsMasked(raw, false, true, rawMask, len(raw)); hit || gm != (ghostBitsMatch{}) {
			return 0, 0, 0, false, 0, false
		}
		rawAbsent := fastAbsentClassical(&fs.RawFlags, e, true)
		if cm, hit := inspectClassicalField(raw, rawMask, true, rawAbsent); hit || cm != (classicalInspectMatch{}) {
			return 0, 0, 0, false, 0, false
		}
		return maxNest, bracketImb, 0, true, structLike, true
	} else {
		if !isStrictCleanSecCHUA(raw, &rawMask) {
			return 0, 0, 0, false, 0, false
		}
		depth := 0
		for _, c := range raw {
			switch c {
			case '"':
				quotesDouble++
			case '(':
				depth++
				if depth > maxNest {
					maxNest = depth
				}
			case ')':
				if depth > 0 {
					depth--
				} else {
					bracketImb++
				}
			}
		}
		bracketImb += depth
	}
	// Reject any >= 16B token that could activate Base64Peek.
	runStart := -1
	var runClasses byte
	for i := 0; i <= len(raw); i++ {
		var cls byte
		if i < len(raw) {
			cls = httpB64TokenClass[raw[i]]
		}
		if cls != 0 {
			if runStart < 0 {
				runStart = i
				runClasses = 0
			}
			runClasses |= cls
		} else if runStart >= 0 {
			seg := raw[runStart:i]
			if len(seg) >= 16 && (len(seg) > 680 || len(seg)%4 != 1) &&
				runClasses&(httpB64Upper|httpB64Other) == (httpB64Upper|httpB64Other) &&
				(runClasses&httpB64Punct != 0 || len(seg) >= 24) &&
				httpSegmentTriggersBase64Peek(seg, runClasses) {
				return 0, 0, 0, false, 0, false
			}
			runStart = -1
		}
	}
	e := w.engine
	fs := w.ensureFast()
	tables := getHTTPFastScalarTables(e)
	skipSubs := (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams)
	if !e.prog.VerifyZeroRawEffectsASCIIWithScratch(raw, &tables.fastWordReject, skipSubs, fs) {
		return 0, 0, 0, false, 0, false
	}
	if (len(raw) > configPendingSpace && possibleSpaceOverflow(raw)) ||
		(len(raw) >= 24 && raw[3] == ' ' && raw[6] == ' ' && raw[9] == ':' && raw[12] == ':') {
		return 0, 0, 0, false, 0, false
	}
	if gm, hit := inspectGhostBitsMasked(raw, false, true, rawMask, len(raw)); hit || gm != (ghostBitsMatch{}) {
		return 0, 0, 0, false, 0, false
	}
	rawAbsent := fastAbsentClassical(&fs.RawFlags, e, true)
	if cm, hit := inspectClassicalField(raw, rawMask, true, rawAbsent); hit || cm != (classicalInspectMatch{}) {
		return 0, 0, 0, false, 0, false
	}
	return maxNest, bracketImb, quotesDouble, false, 0, true
}

// mayBeCleanEncodedScalar is an exact O(1) necessary filter for encodedScalar(raw)
// when raw is guaranteed to contain no '=' and no '%' bytes.
func mayBeCleanEncodedScalar(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > 384 {
		return false
	}
	c0 := raw[0]
	first := unhex(c0)<<4 | unhex(raw[1])
	if n&1 == 0 && (first == ';' || first == '&' || first == '|' || first == '$' || first == 0x60) {
		return true
	}
	if n > 344 || n%4 == 1 || (c0 != 'C' && !(c0 >= 'I' && c0 <= 'Z' || c0 >= 'a' && c0 <= 'f')) {
		return false
	}
	for q := 0; q < 8; q += 4 {
		x, y, z, t := httpBase64Index[raw[q]], httpBase64Index[raw[q+1]], httpBase64Index[raw[q+2]], httpBase64Index[raw[q+3]]
		if x|y|z|t >= 64 {
			return false
		}
		d0 := x<<2 | y>>4
		d1 := y<<4 | z>>2
		d2 := z<<6 | t
		if (d0 < ' ' && d0 != '\t' || d0 > 126) ||
			(d1 < ' ' && d1 != '\t' || d1 > 126) ||
			(d2 < ' ' && d2 != '\t' || d2 > 126) {
			return false
		}
	}
	return true
}

func neutralFastScalarField(f httpParamRef, m *httpFieldMeta, raw []byte) bool {
	if m.risk != 0 || m.noTrack || m.overflow || m.filename ||
		(f.loc != LocQuery && f.loc != LocBody) || m.component != httpValueOnly ||
		len(raw) == 0 || len(raw) != len(f.value) {
		return false
	}
	alphas, punct := 0, 0
	for _, c := range raw {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			alphas++
		} else if c == '.' || c == '_' || c == '-' {
			punct++
			if punct > 1 {
				return false
			}
		} else {
			return false
		}
	}
	return alphas > 0
}

func (w *HTTPRegionWorkspace) verifyZeroRawEffectsIdentOrDot(raw []byte, fieldName string, loc ParamLocation, hasDot, hasTilde bool) bool {
	if len(raw) >= 12 && bytes.Contains(raw, []byte("eyJ")) {
		return false
	}
	e := w.engine
	fs := w.ensureFast()
	tables := getHTTPFastScalarTables(e)
	skipSubs := (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams)
	if !e.prog.VerifyZeroRawEffectsASCIIWithScratch(raw, &tables.fastWordReject, skipSubs, fs) {
		return false
	}
	rawMask := computeBytePresenceMask(raw)
	if gm, ok := inspectGhostBitsMasked(raw, false, true, rawMask, len(raw)); ok || gm != (ghostBitsMatch{}) {
		return false
	}
	rawAbsent := fastAbsentClassical(&fs.RawFlags, e, true)
	if cm, ok := inspectClassicalField(raw, rawMask, true, rawAbsent); ok || cm != (classicalInspectMatch{}) {
		return false
	}
	if mayBeCleanEncodedScalar(raw) && encodedScalar(raw).family != "" {
		return false
	}
	if hasDot || hasTilde || len(raw) <= 4 {
		if uploadFilenameMasked(raw, false, &rawMask).family != "" {
			return false
		}
		if fieldResourcePathProofMasked(raw, fieldName, &rawMask).family != "" {
			return false
		}
	}
	if (loc == LocQuery || loc == LocBody) && morpheme.MayHaveTextTransferASCII(raw) {
		return false
	}
	return true
}
