//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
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
	session                       FieldSession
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
	collectGlobal, collectWindows bool
	omitKeySketch                 bool
	legacyJSONStrings             bool
	global                        HTTPGlobalVector
	aggregate                     HTTPGlobalFacts
	rankInputs                    []httpRankInput
	windows                       []ragel.SyntaxWindow
	jsonKeys                      [64]jsonKeySlot
	ranker                        *HTTPRegionRanker
	refocus, delaySpectrum        bool
	delayKeys                     bool
	deferRawSketch                bool

	refocused          int
	originHostHash     uint64
	originDomainHash   uint64
	timingHostHash     uint64
	short              httpShortGroups
	budget             httpRegionBudget
	views              httpParamViews
	totals             httpFieldTotals
	engine             *payloadRulesEngine
	top                ragel.RegionTopK
	selection          ragel.RegionSelection
	keptValues         int
	worstValueScore    float32
	fastDiscarded      int
	fastDiscardedPeak  float32
	sparseActive       bool
	fastSparseSkip     bool
	zeroActiveRequest  bool
	forceAllLamps      bool
	islandDiag         *islandDiagSession
	projectionStats    ProjectionStats
	zeroSignalValues   int
	zeroSignalSkipped  int
	zeroSignalBytes    int
	zeroSigPeaks       [10]float32
	zeroSigSums        [8]float32
	zeroSigWinMax      [8]uint8
	activeCookieValues int
	prefixes           [][88]float32
	late               []retainedSpectrum
	fastTopLate        []fastDelayedSlot
	fastIdentLate      []fastDelayedSlot
	vScreenBuf         PVec2x
	out                []HTTPRegion
	peak               [5]float32

	// Reusable per-request emit state (zero heap escape for selectHTTPRegionsInto).
	emitFn          func(*FieldResult)
	emitPayloadPlan *payloadActions
	emitReq         []byte
	emitLim         ragel.RegionLimits
	emitSt          httpEmitState
	emitStDirty     bool
	shortDirty      bool
	queryHPP        httpParamConflictLedger
	formHPP         httpParamConflictLedger
	cookieHPP       httpParamConflictLedger
}

type httpEmitState struct {
	proto            httpProtocolFacts
	method           string
	rawTarget        string
	pendingHeader    string
	pendingHeaderPar int
	pendingKey       string
	pendingKeyPar    int
	pendingKeyBad    bool
	pendingKeyPlain  bool
	pendingPart      string
	hasIdentifiers   bool
	hasFormValue     bool
	settingNameIdx   int
	settingBodyIdx   int
	settingNamed     settingFormat
	settingParsed    settingFormat
	settingEscAngles bool
}

func (st *httpEmitState) reset() {
	st.proto.reset()
	st.method = ""
	st.rawTarget = ""
	st.pendingHeader = ""
	st.pendingHeaderPar = 0
	st.pendingKey = ""
	st.pendingKeyPar = 0
	st.pendingKeyBad = false
	st.pendingKeyPlain = false
	st.pendingPart = ""
	st.hasIdentifiers = false
	st.hasFormValue = false
	st.settingNameIdx = 0
	st.settingBodyIdx = 0
	st.settingNamed = 0
	st.settingParsed = 0
	st.settingEscAngles = false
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
	*w = HTTPRegionWorkspace{}
	return nil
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
	w.fastDiscarded = 0
	w.fastDiscardedPeak = 0
	w.projectionStats = ProjectionStats{}
	w.zeroSignalValues = 0
	w.zeroSignalSkipped = 0
	w.zeroSignalBytes = 0
	w.zeroSigPeaks = [10]float32{}
	w.zeroSigSums = [8]float32{}
	w.zeroSigWinMax = [8]uint8{}
	w.activeCookieValues = 0
	w.zeroActiveRequest = false
	w.sparseActive = w.computeSparseActiveEligible(cfg, global)
	if err := w.top.Reset(cfg.Selection); err != nil {
		return HTTPRegionReport{}, err
	}
	w.selection = cfg.Selection
	w.fastSparseSkip = w.sparseActive && w.sparseDropsZeroSignalTopK() &&
		w.context.builder == nil && w.context.route == nil && !w.context.telemetry.active &&
		w.semantic == nil && w.sampling.active == 0 && w.budget.business == nil
	if global && w.probe != nil {
		if err := w.probe.begin(windows, w.sparseActive); err != nil {
			return HTTPRegionReport{}, err
		}
	}
	for i := range w.out {
		w.out[i].Name = ""
		w.out[i].Window = ragel.SyntaxWindow{}
		w.out[i].Prediction = HTTPParamPrediction{}
	}
	if len(w.sampling.out) > 0 {
		clear(w.sampling.out)
		w.sampling.out = w.sampling.out[:0]
	}
	w.out = w.out[:0]
	w.prefixes = w.prefixes[:0]
	w.late = w.late[:0]
	w.fastTopLate = w.fastTopLate[:0]
	w.fastIdentLate = w.fastIdentLate[:0]
	w.windows = w.windows[:0]
	w.values.slots = w.values.slots[:0]
	w.content.values = w.content.values[:0]
	w.content.names = w.content.names[:0]
	w.values.out = w.values.out[:0]
	w.collectGlobal, w.collectWindows = global, windows
	if global {
		w.aggregate = HTTPGlobalFacts{}
	}
	if w.views.coldDirty {
		clear(w.views.fields[:cap(w.views.fields)])
		w.views.coldDirty = false
	}
	w.views.fields = w.views.fields[:0]
	w.views.references = w.views.references[:0]
	if w.shortDirty {
		w.short.first = [httpShortGroupLimit]uint8{}
	}
	w.shortDirty = true
	w.short.refs = nil
	w.views.short = &w.short
	w.views.useLarge = false
	w.views.index.refs, w.views.index.rows = nil, nil
	if len(w.views.groups) > 0 {
		clear(w.views.groups)
	}
	w.totals = httpFieldTotals{}
	w.peak = [5]float32{}
	w.ranker = cfg.Ranker
	w.refocus, w.refocused = cfg.Refocus, 0
	w.budget = httpRegionBudget{
		jsonBoundariesOnly: w.semantic == nil,
		framing:            w.framing,
		positions:          w.trace != nil || w.wireTrace != nil,
		checkEnvelope:      w.values.shadowing || w.wireTrace != nil && w.wireTrace.checkEnvelope,
		screen:             w.context.screen,
		maxFields:          cfg.Limits.MaxRegions,
		maxBytes:           cfg.Limits.MaxBytes,
		decodeBytes:        w.context.decodeBytes,
		contentDecoded:     w.context.contentDecoded,
	}
	b := &w.frame.batch
	b.initFast()
	b.slots = b.slots[:0]
	b.rawSlices = b.rawSlices[:0]
	b.stats = HTTPScanStats{InputBytes: len(rawReq)}
	b.regions, b.views = &w.budget, &w.views
	if w.collectGlobal || w.values.active && !w.values.filtering {
		w.values.submitted = w.values.submitted[:0]
		w.budget.valueDetails = &w.values
	}
	defer w.releaseInput()

	idSel := cfg.Selection
	idSel.MinK = min(1, idSel.MinK)
	if w.sparseDropsZeroSignalTopK() {
		idSel.MinK = 0
	}
	w.identifiers.reset(idSel)

	w.emitReq = rawReq
	w.emitLim = cfg.Limits
	if w.emitStDirty {
		w.emitSt.reset()
	}
	w.emitStDirty = true
	w.queryHPP.reset()
	w.formHPP.reset()
	w.cookieHPP.reset()
	if w.emitFn == nil {
		w.emitFn = w.emitHTTPRegionField
	}
	if w.emitPayloadPlan == nil {
		w.emitPayloadPlan, _ = httpPayloadActions()
	}

	if err := w.session.resetHTTPPtr(plans.FlowRequest, 0, w.emitFn); err != nil {
		return HTTPRegionReport{}, err
	}
	w.session.session.consumer.refocus = w.refocus
	if w.session.session.consumer.fold != nil {
		w.session.session.consumer.fold.refocus = w.refocus
	}
	w.attachFastFieldHook()
	used, err := w.session.Feed(rawReq, true)
	if err != nil {
		return HTTPRegionReport{}, err
	}
	cov := w.session.Coverage()
	proto := &w.emitSt.proto
	method := w.emitSt.method
	rawTarget := w.emitSt.rawTarget
	hasIdentifiers := w.emitSt.hasIdentifiers
	b.stats.InputFields = len(b.slots)
	b.stats.PayloadBytes = w.budget.used
	b.stats.Smuggling |= proto.smuggling
	b.stats.TrustHeaders |= proto.trust
	b.stats.CookieFragments += proto.cookieFragments
	b.stats.CookieAnomalies += proto.cookieAnomalies
	b.stats.CookieDuplicates += proto.cookieDuplicates
	if proto.cookieNamesIncomplete {
		b.stats.CookieNamesIncomplete = true
	}
	if proto.framingConflict {
		b.stats.mark(HTTPFramingConflict)
	}
	if w.context.screen {
		if proto.opaqueDash && !proto.request.upload && proto.sawContentType &&
			cov.CoreStatus&(ragel.Invalid|ragel.Partial) == ragel.Invalid|ragel.Partial {
			proto.smuggling |= HTTPSmuggleTEObfuscated
		}
		if proto.isMultipart && len(proto.firstCT) > 0 {
			ct := unsafeStrBytes(proto.firstCT)
			if !proto.request.upload {
				var mpBody []byte
				if proto.mpOpaqueEnd > proto.mpOpaqueStart && proto.mpOpaqueEnd <= len(rawReq) {
					mpBody = rawReq[proto.mpOpaqueStart:proto.mpOpaqueEnd]
				}
				if len(mpBody) > 0 {
					if recordBoundaryAnomaly(ct, recordBoundary.RecordParameter(ct), mpBody) {
						proto.smuggling |= HTTPSmuggleTEObfuscated
					}
				} else if cov.CoreStatus&ragel.Invalid != 0 {
					a := recordBoundary.RecordParameter(ct)
					if a.Role == plans.MIMEBoundary && (a.Status != 0 || a.Space || a.ValueEnd <= a.ValueStart || a.ValueEnd-a.ValueStart > plans.PartBoundaryLimit) {
						proto.smuggling |= HTTPSmuggleTEObfuscated
					}
				}
			} else if proto.mpOpaqueEnd > proto.mpOpaqueStart && proto.mpOpaqueEnd <= len(rawReq) {
				opq := trimScalar(rawReq[proto.mpOpaqueStart:proto.mpOpaqueEnd])
				if len(opq) > 0 && !sliceHasPrefixASCII(opq, "x-r") &&
					(sliceHasPrefixASCII(opq, "<script") || sliceHasPrefixASCII(opq, "' or ") || sliceHasPrefixASCII(opq, "--")) {
					proto.smuggling |= HTTPSmuggleTEObfuscated
				}
			}
		}
		if cov.CoreFlags&plans.AmbiguousLength != 0 {
			proto.smuggling |= HTTPSmuggleCLConflict
		}
		if cov.CoreFlags&plans.ChunkExtension != 0 {
			proto.smuggling |= HTTPSmuggleTEObfuscated
		}
		if proto.teCount > 0 && cov.CoreStatus&ragel.Invalid != 0 && cov.CoreStatus&(ragel.Recovered|ragel.Partial) != 0 {
			proto.smuggling |= HTTPSmuggleTEObfuscated
		}
		if used > 0 && used < len(rawReq) && hasCLSurplusSmuggling(rawReq[used:], proto.hasValidCL || proto.teCount > 0) {
			proto.smuggling |= HTTPSmuggleEmbeddedRequest
		}
		if proto.teCount > proto.teChunked {
			proto.smuggling |= HTTPSmuggleTEObfuscated
		}
		if proto.proxyAuthCount > 1 || (proto.authCount > 0 && proto.proxyAuthCount > 0) || proto.routeOverrideCount >= 2 ||
			(proto.methodOverrideMut && (proto.method == "GET" || proto.method == "HEAD" || proto.method == "OPTIONS")) {
			proto.trust |= HTTPTrustMultiHeaderConflict
			proto.trustConflictAlert = true
		}
		proto.finalizeScreen(w.framing.WireMessage)
		w.resolvePendingNavigation()
		if w.context.pendingUpload.d.recover && uint(w.context.pendingUpload.index) < uint(len(b.slots)) &&
			uint(w.context.pendingUpload.index) < uint(len(w.views.fields)) &&
			w.uploadPair(w.context.pendingUpload.index, b.slots[w.context.pendingUpload.index], &w.views.fields[w.context.pendingUpload.index]) {
			w.keepRelation(w.context.pendingUpload.index, w.context.pendingUpload.loc, w.context.pendingUpload.d)
			w.context.pendingUpload.d = islandDecision{}
		}
		b.stats.Smuggling |= proto.smuggling
		b.stats.TrustHeaders |= proto.trust
		if proto.smuggling != 0 || proto.pathWireAlert == wireAlertSmuggling {
			loc := LocHeader
			if proto.smuggling == 0 {
				loc = LocPath
			}
			w.recordDirectBehavior(0, loc, HTTPBehaviorSmuggling, ragel.TrackRaw)
		} else if proto.trust&HTTPTrustSyntaxInjection != 0 || proto.trustConflictAlert {
			w.recordDirectBehavior(0, LocHeader, HTTPBehaviorTrustHeaderPoison, ragel.TrackRaw)
		} else if proto.pathWireAlert == wireAlertHPP {
			w.recordFieldProofFacts(0, LocPath, HTTPBehaviorHPP, ragel.TrackRaw)
		}
		if beh := scalarBehToHTTP(proto.pathNormBeh); beh != 0 {
			w.recordFieldProofFacts(0, LocPath, beh, ragel.TrackRaw)
		}
		if rep := w.queryHPP.selectedReplacement(); rep > 0 {
			w.recordFieldProofFacts(rep-1, LocQuery, HTTPBehaviorHPP, ragel.TrackRaw)
		} else if rep := w.formHPP.selectedReplacement(); rep > 0 {
			w.recordFieldProofFacts(rep-1, LocBody, HTTPBehaviorHPP, ragel.TrackRaw)
		} else if rep := w.cookieHPP.selectedReplacement(); rep > 0 {
			w.recordFieldProofFacts(rep-1, LocCookie, HTTPBehaviorHPP, ragel.TrackRaw)
		} else if proto.jsonHPP {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorHPP, ragel.TrackRaw)
		} else if proto.method == "POST" && proto.queryValueCount > 0 && w.emitSt.hasFormValue {
			if rep := findCrossLocationQueryFormConflict(b); rep > 0 {
				w.recordFieldProofFacts(rep-1, LocBody, HTTPBehaviorHPP, ragel.TrackRaw)
			}
		}
		if proto.uploadBehavior {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorFileUpload, ragel.TrackRaw)
		} else if beh := scalarBehToHTTP(proto.uploadTupleBeh); beh != 0 && !w.context.telemetry.active && !w.context.securityReport.active && w.context.evidence.Kind == 0 {
			w.recordFieldProofFacts(0, proto.uploadTupleLoc, beh, ragel.TrackRaw)
		}
		if proto.jsonMethodSmuggle || (proto.jsonSmuggle && (proto.jsonSawHeaders || proto.jsonSawBody)) {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorEmbeddedSmuggling, ragel.TrackRaw)
		}
		if proto.jsonDeser {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorDeserialization, ragel.TrackRaw)
		}
		if proto.jsonAuthTamper {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorAuthTamper, ragel.TrackRaw)
		} else if proto.jsonParserDiff {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorJSONParser, ragel.TrackRaw)
		}
		if proto.jsonNoSQLOp {
			w.recordFieldProofFacts(0, LocBody, HTTPBehaviorQueryOperator, ragel.TrackRaw)
		}
		if w.emitSt.settingNamed != 0 && w.emitSt.settingNamed == w.emitSt.settingParsed {
			w.context.settings = finalizeSettingPair(b, &w.emitSt)
		}
	}
	if !cov.Done || cov.CoreStatus&(ragel.Partial|ragel.Overflow|ragel.Truncated) != 0 || used != len(rawReq) || cov.Flow.Dropped != 0 || cov.Machine.Dropped != 0 {
		b.stats.Incomplete = true
	}
	proto.request.project(&w.budget.block)

	w.zeroActiveRequest = w.sparseActive && w.keptValues == 0
	ranks := w.top.Finish()
	discarded, highest := w.top.Discarded()
	discarded += w.fastDiscarded
	if w.fastDiscardedPeak > highest {
		highest = w.fastDiscardedPeak
	}
	if w.sparseActive {
		discarded += w.zeroSignalSkipped
	}
	var nameRanks []ragel.RegionRank
	if hasIdentifiers {
		nameRanks = w.identifiers.finish(len(ranks), cfg.Selection.MaxK, &discarded, &highest)
	}
	selected := len(ranks) + len(nameRanks)
	if cap(w.out) < selected {
		w.out = make([]HTTPRegion, selected)
	} else {
		w.out = w.out[:selected]
	}
	n := len(b.slots)
	values := n - w.totals.identifiers
	count := httpFieldCount(values)
	var sketch httpTokenSketch
	var route *httpTokenSketch
	if (selected > 0 || w.sampling.active > 0 || w.probe != nil) &&
		(w.views.snapshot || !w.omitKeySketch || cfg.Model != nil || w.sampling.active > 0 || w.probe != nil) {
		route = &sketch
		if method != "" || rawTarget != "" {
			route.addPrefixRoute("R:", method, rawTarget)
		}
	}
	for j, r := range ranks {
		i := r.Index
		f := &b.slots[i]
		out := &w.out[j]
		if r.Slot < len(w.fastTopLate) && w.fastTopLate[r.Slot].active {
			w.finishFastSlot(&w.fastTopLate[r.Slot], &w.prefixes[r.Slot])
		}
		if windows && r.Slot < len(w.windows) {
			out.Window = w.windows[r.Slot]
		}
		out.Identifier = w.views.fields[i].identifier
		out.Index, out.Name, out.Location, out.Rank = i, f.name, f.loc, r.Score
		w.totals.finishPrefix(&w.views, i, f, &w.prefixes[r.Slot], &w.budget.block, b, route, count, &out.Vector)
		if cfg.Model != nil {
			out.Prediction = cfg.Model.Predict(&out.Vector)
		}
	}
	for j, r := range nameRanks {
		i := r.Index
		f := &b.slots[i]
		slot := &w.identifiers.fields[r.Slot]
		if r.Slot < len(w.fastIdentLate) && w.fastIdentLate[r.Slot].active {
			w.finishFastSlot(&w.fastIdentLate[r.Slot], &slot.prefix)
		}
		out := &w.out[len(ranks)+j]
		out.Index, out.Name, out.Location, out.Rank = i, f.name, f.loc, r.Score
		out.Identifier, out.Window = true, slot.window
		w.totals.finishPrefix(&w.views, i, f, &slot.prefix, &w.budget.block, b, route, count, &out.Vector)
	}
	if w.views.snapshot {
		w.views.snapshot = false
	}
	if global {
		w.aggregate.context.capture(w, values, count)
		w.aggregate.complete = w.values.globalPeaks == nil
		w.aggregate.project(&w.global)
	}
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

func (w *HTTPRegionWorkspace) emitHTTPRegionField(res *FieldResult) {
	rawReq := w.emitReq
	lf := res.liveFacts()
	start, end := lf.RawStart, lf.RawEnd
	if start < 0 {
		start = 0
	}
	if end > len(rawReq) {
		end = len(rawReq)
	}
	if end < start {
		end = start
	}
	raw := rawReq[start:end]
	text := unsafe.String(unsafe.SliceData(raw), len(raw))
	id := res.Identity
	v, ok := res.vectorPtr()
	st := &w.emitSt
	obsName := st.pendingHeader
	if (id.Part == plans.FlowQueryValue || id.Part == plans.FlowFormValue) && id.Parent == st.pendingKeyPar {
		obsName = st.pendingKey
	}
	st.proto.observeRequest(res, v, ok, text, raw, obsName, w.framing.UntrustedClientIPHeaders)
	var (
		loc       ParamLocation
		locIdx    int
		name      string
		container uint8
		isIdent   bool
	)
	switch id.Part {
	case plans.FlowMethod:
		if st.proto.method != "" {
			st.method = st.proto.method
		} else {
			st.method = text
		}
		return
	case plans.FlowProtocol, plans.FlowStatusCode, plans.FlowReason:
		return
	case plans.FlowHeaderName:
		st.pendingHeader, st.pendingHeaderPar = text, id.Parent
		return
	case plans.FlowPartName:
		st.pendingPart = text
		return
	case plans.FlowTarget:
		st.rawTarget = text
		loc, locIdx, name = LocPath, 0, "_uri_path"
	case plans.FlowHeaderValue:
		if !shouldAdmitHeaderValue(id.Property, res.State, v) {
			return
		}
		loc, locIdx = LocHeader, 3
		if id.Parent == st.pendingHeaderPar {
			name = st.pendingHeader
		}
	case plans.FlowQueryName:
		st.pendingKey, st.pendingKeyPar = text, id.Parent
		st.pendingKeyBad = hasBadPairKeyMask(&lf.Raw.Mask)
		st.pendingKeyPlain = isPlainIdentKeyMask(text, &lf.Raw.Mask)
		loc, locIdx, name = LocQuery, 1, text
		isIdent = !id.Bare
	case plans.FlowQueryValue:
		loc, locIdx = LocQuery, 1
		if id.Parent == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowCookieName:
		st.pendingKey, st.pendingKeyPar, st.pendingKeyBad = text, id.Parent, false
		st.pendingKeyPlain = isPlainIdentKeyMask(text, &lf.Raw.Mask)
		loc, locIdx, name = LocCookie, 4, text
		isIdent = !id.Bare
	case plans.FlowCookieValue:
		loc, locIdx = LocCookie, 4
		if id.Parent == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowFormName:
		st.pendingKey, st.pendingKeyPar = text, id.Parent
		st.pendingKeyBad = hasBadPairKeyMask(&lf.Raw.Mask)
		st.pendingKeyPlain = isPlainIdentKeyMask(text, &lf.Raw.Mask)
		loc, locIdx, name, container = LocBody, 2, text, httpForm
		isIdent = !id.Bare
	case plans.FlowFormValue:
		loc, locIdx, container = LocBody, 2, httpForm
		if id.Parent == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowJSONName:
		loc, locIdx, name, container = LocBody, 2, text, httpJSON
		isIdent = !id.Bare
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		loc, locIdx, container = LocBody, 2, httpJSON
		if res.KeyEnd > 0 && res.KeyStart >= 0 && res.KeyStart <= res.KeyEnd && res.KeyEnd <= start {
			name = unsafe.String(unsafe.SliceData(rawReq[res.KeyStart:res.KeyEnd]), res.KeyEnd-res.KeyStart)
		}
	case plans.FlowPartHeader, plans.FlowPartData:
		if id.Part == plans.FlowPartData && isPureBinaryMediaPart(res, v) {
			return
		}
		loc, locIdx, name, container = LocBody, 2, st.pendingPart, httpMultipart
	case plans.FlowBody, plans.FlowOpaque:
		if id.Part == plans.FlowOpaque && (lf.Role == plans.BadHeaderLine || lf.Role == plans.TrailerName || lf.Role == plans.TrailerValue || lf.Role == plans.ChunkSurplus) {
			return
		}
		loc, locIdx, name = LocBody, 2, "_body"
	default:
		return
	}

	b := &w.frame.batch
	if w.emitLim.MaxRegions > 0 && len(b.slots) >= w.emitLim.MaxRegions {
		b.stats.mark(HTTPFieldLimit)
		return
	}
	if w.emitLim.MaxBytes > 0 && w.budget.used+len(raw) > w.emitLim.MaxBytes {
		b.stats.mark(HTTPPayloadLimit)
		return
	}
	if id.Part == plans.FlowJSONName || id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral || (id.Part == plans.FlowOpaque && st.proto.jsonSeen) {
		st.proto.observeJSONField(id.Part, id.Parent, int32(id.Scope.ID), id.Scope.Tag, uint8(id.Scope.Depth), text, &lf.Raw.Mask, &w.jsonKeys)
	}

	partial := false
	if !ok {
		switch res.State {
		case FieldPartial:
			v = (*PVec2x)(&res.Projection.Vector)
			partial = true
		case FieldEmpty:
		case FieldIncomplete:
			b.stats.Incomplete = true
			return
		default:
			return
		}
	}

	win := lf.Raw.Surface.Window
	if !res.Shared && res.View != ragel.RawView && lf.Derived.Surface.WindowKnown {
		win = lf.Derived.Surface.Window
	}

	if isIdent && id.Part != plans.FlowJSONName && v != nil && maxParamSlotAttack(v) >= minHTTPValueRisk {
		const (
			formKeySpec0 = (1 << ' ') | (1 << '\t') | (1 << '/') | (1 << '%') | (1 << '=') | (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '$') | (1 << '(') | (1 << ')') | (1 << ';')
			formKeySpec1 = (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('|' - 64)) | (1 << ('\\' - 64))
		)
		rm := &lf.Raw.Mask
		if rm[0]&formKeySpec0 != 0 || rm[1]&formKeySpec1 != 0 || rm[2]|rm[3] != 0 {
			isIdent = false
		}
	}

	idx := len(b.slots)
	b.slots = append(b.slots, httpParamRef{loc: loc, name: name, value: text})
	if w.context.screen && !isIdent && len(name) > 0 && len(text) > 0 {
		keyPlain := st.pendingKeyPlain && id.Parent == st.pendingKeyPar
		if id.Part == plans.FlowQueryValue {
			w.queryHPP.recordMasked(name, text, &lf.Raw.Mask, keyPlain, idx, b.slots)
		} else if id.Part == plans.FlowFormValue {
			st.hasFormValue = true
			w.formHPP.recordMasked(name, text, &lf.Raw.Mask, keyPlain, idx, b.slots)
		} else if id.Part == plans.FlowCookieValue {
			w.cookieHPP.recordCookieMasked(name, text, keyPlain, idx, b.slots)
		}
		if st.pendingKeyBad && id.Parent == st.pendingKeyPar &&
			(id.Part == plans.FlowQueryValue || id.Part == plans.FlowFormValue) &&
			len(name)+1+len(text) <= 512 && !w.context.telemetry.active && !w.context.securityReport.active {
			if beh, tr := proveSplitAssignmentPair(name, text, id.Part == plans.FlowFormValue); beh != 0 {
				w.recordFieldProofFacts(idx, loc, beh, tr)
			}
		}
	}
	if w.work != nil {
		b.rawSlices = append(b.rawSlices, raw)
	}
	truncated := partial || lf.Status&(ragel.Pending|ragel.Partial|ragel.Overflow|ragel.Truncated) != 0
	fieldTruncated := partial || lf.Status&(ragel.Overflow|ragel.Truncated) != 0
	m := w.views.appendFast(len(raw), container, isIdent, truncated, 0)
	if container == httpJSON {
		m.scope = id.Scope.ID
		m.depth = int(id.Scope.Depth)
	} else if id.Part == plans.FlowHeaderValue && id.Property.ID != 0 {
		m.reqHeaderID = id.Property.ID
		m.coldDirty = true
	}
	if res.liveStats != nil {
		m.captureLive(res.liveStats, res.liveAct)
	}
	if sum := res.liveSummary; sum != nil {
		b.stats.SerializedContent |= sum.serializedContent
		b.stats.JWT |= sum.jwtObs
		if sum.benignSerialized ||
			(sum.serializedContent != 0 && sum.serialState == serialStateVerifiedBenign &&
				!sum.witnessThreat && !truncated && res.liveStats != nil && res.liveStats.HTMLEntCount == 0 &&
				(container == httpJSON || (res.liveStats.NormByteMask[1]&(1<<('\\'-64)) == 0 && res.liveStats.HexUniEsc == 0))) {
			m.benignSerialized = true
			m.coldDirty = true
			if idx > 0 && container == httpJSON {
				for back := idx - 1; back >= 0 && idx-back <= 4; back-- {
					pm := &w.views.fields[back]
					if pm.container == httpJSON && pm.component == httpNameOnly && pm.scope == m.scope {
						if pm.binding(b.slots[back].name)&bindingType != 0 {
							pm.benignSerialized = true
							pm.coldDirty = true
						}
					}
				}
			}
		}
		if sum.jwtObs == JWTUnsigned && !isAuthCredentialKeyName(name) &&
			(!sum.witnessThreat || HTTPBehavior(sum.witnessBehavior) == HTTPBehaviorAuthTamper) {
			m.benignUnsignedJWT = true
			m.coldDirty = true
		}
		if w.context.screen && !w.context.securityReport.active && !w.context.telemetry.active &&
			!isIdent && !fieldTruncated && (res.liveStats == nil || !res.liveStats.HasFences) {
			if sum.witnessBehavior != 0 {
				beh := HTTPBehavior(sum.witnessBehavior)
				if !(beh == HTTPBehaviorSSRF && (loc == LocHeader && name == "referer")) &&
					!(beh == HTTPBehaviorAuthTamper && sum.jwtObs == JWTUnsigned && !isAuthCredentialKeyName(name)) {
					w.recordDirectBehavior(idx, loc, beh, sum.witnessTrack)
				}
			} else if beh, tr := evalWireGateBehavior(sum, name, loc, container, res.liveStats, v); beh != 0 {
				w.recordDirectBehavior(idx, loc, beh, tr)
			}
		}
	}
	if w.views.short != nil {
		if idx < httpShortGroupLimit {
			w.short.refs = b.slots
		} else {
			w.spillShortGroups(b.slots)
		}
	} else if w.views.useLarge {
		w.views.large.refs = b.slots
	}
	w.budget.used += len(raw)

	dsk := res.deferredSketch
	hasDelayed := dsk.Width() > 0 && v != nil
	if w.context.screen && !isIdent && res.liveStats != nil && v != nil && w.emitPayloadPlan != nil {
		pl := w.emitPayloadPlan
		fl := &pl.flags
		if v[DimPrimSQLFunc] > 0 && v[DimPrimSQLFunc] < .8 && v[DimPrimSQLFunc] == v[Dim2xSubSQLiTimeError] {
			if canScreenSQLTimeConjunction(v, res.liveStats, res.liveAct, pl) {
				w.vScreenBuf = *v
				w.vScreenBuf[DimPrimSQLFunc] = 0
				w.vScreenBuf[Dim2xSubSQLiTimeError] = 0
				v = &w.vScreenBuf
			}
		}
		if !truncated && !w.context.securityReport.active && !w.context.telemetry.active {
			hasDecLive := res.liveStats.HasDecoded && res.liveStats.NormLen > 0 && res.liveAct.Available(ragel.TrackDecoded)
			if (loc == LocQuery || loc == LocBody) && res.liveStats.NullBytes == 0 && res.liveStats.ValidUTF8 && !res.liveStats.HasFences {
				if v[Dim2xSubCRLFHeaderSplit] >= minHTTPValueRisk && loneRecordSignal(v, Dim2xSubCRLFHeaderSplit) &&
					res.liveAct.VisibleFlag(hasDecLive, fl.recordTextBenign) {
					if v != &w.vScreenBuf {
						w.vScreenBuf = *v
						v = &w.vScreenBuf
					}
					w.vScreenBuf[Dim2xSubCRLFHeaderSplit] = 0
					w.vScreenBuf[Dim2xMultiPrimConfirm] = 0
				} else if v[DimPrimSensitivePath] >= minHTTPValueRisk && loneRecordSignal(v, DimPrimSensitivePath) &&
					res.liveAct.VisibleFlag(hasDecLive, fl.recordLogBenign) {
					if v != &w.vScreenBuf {
						w.vScreenBuf = *v
						v = &w.vScreenBuf
					}
					w.vScreenBuf[DimPrimSensitivePath] = 0
					w.vScreenBuf[Dim2xMultiPrimConfirm] = 0
				} else if v[Dim2xFormatProtoAnomaly] >= minHTTPValueRisk && loneRecordSignal(v, Dim2xFormatProtoAnomaly) &&
					!m.residual && !m.benignSerialized &&
					res.liveAct.Flag(ragel.TrackRaw, fl.recordLabelBenign) {
					if v != &w.vScreenBuf {
						w.vScreenBuf = *v
						v = &w.vScreenBuf
					}
					w.vScreenBuf[Dim2xFormatProtoAnomaly] = 0
					w.vScreenBuf[Dim2xMultiPrimConfirm] = 0
				}
			}
			if id.Part == plans.FlowTarget && !res.liveStats.HasDecoded &&
				v[DimPrimSensitivePath] >= minHTTPValueRisk && loneRecordSignal(v, DimPrimSensitivePath) &&
				!res.liveAct.Flag(ragel.TrackRaw, fl.pathSensitiveWire) {
				if v != &w.vScreenBuf {
					w.vScreenBuf = *v
					v = &w.vScreenBuf
				}
				w.vScreenBuf[DimPrimSensitivePath] = 0
				w.vScreenBuf[Dim2xMultiPrimConfirm] = 0
			}
			if res.View == ragel.JSONView && !res.Shared && !res.liveStats.HasDecoded &&
				res.liveStats.URLEncBytes == 0 && res.liveStats.HexUniEsc == 0 && res.liveStats.Freq['%'] == 0 &&
				v[Dim2xSubCRLFHeaderSplit] >= minHTTPValueRisk && loneRecordSignal(v, Dim2xSubCRLFHeaderSplit) &&
				!res.liveAct.Flag(ragel.TrackRaw, fl.headerTransition) &&
				res.liveAct.Register(ragel.TrackRaw, pl.regs.scalarProofBehavior) == 0 &&
				res.liveAct.Register(ragel.TrackRaw, pl.regs.structColdBehavior) == 0 {
				if v != &w.vScreenBuf {
					w.vScreenBuf = *v
					v = &w.vScreenBuf
				}
				w.vScreenBuf[Dim2xSubCRLFHeaderSplit] = 0
				w.vScreenBuf[Dim2xMultiPrimConfirm] = 0
			}
			if (loc == LocQuery || loc == LocBody) && (container == httpForm || container == httpJSON || loc == LocQuery) &&
				res.liveStats.NullBytes == 0 && res.liveStats.ValidUTF8 && !res.liveStats.HasFences {
				switch name {
				case "file", "filename":
					if st.settingNameIdx == 0 && v[DimPrimSensitivePath] >= minHTTPValueRisk &&
						loneRecordSignalExcept(v, DimPrimSensitivePath, Dim2xShortProbeRisk) {
						if res.liveAct.VisibleFlag(hasDecLive, fl.settingNameINI) {
							st.settingNameIdx, st.settingNamed = idx+1, sectionSettings
						} else if res.liveAct.VisibleFlag(hasDecLive, fl.settingNameConfig) {
							st.settingNameIdx, st.settingNamed = idx+1, elementSettings
						}
					}
				case "content", "fileContent", "file_content":
					if st.settingBodyIdx == 0 {
						if res.liveAct.VisibleFlag(hasDecLive, fl.settingBodyINI) &&
							maxParamSlotAttack(v) == 0 && v[DimReconScannerSignal] == 0 && v[DimEvasionUnicodeSplit] == 0 {
							st.settingBodyIdx, st.settingParsed = idx+1, sectionSettings
						} else if res.liveAct.VisibleFlag(hasDecLive, fl.settingBodyConfig) {
							if maxParamSlotAttack(v) == 0 && v[DimReconScannerSignal] == 0 && v[DimEvasionUnicodeSplit] == 0 {
								st.settingBodyIdx, st.settingParsed = idx+1, elementSettings
							} else if container == httpJSON && v[Dim2xEvasionPackerObfusc] == .92 &&
								loneRecordSignal(v, Dim2xEvasionPackerObfusc) &&
								res.liveStats.B64Len == 0 && res.liveStats.URLEncBytes == 0 &&
								res.liveStats.HTMLEntCount == 0 && res.liveStats.CommentHits == 0 {
								st.settingBodyIdx, st.settingParsed, st.settingEscAngles = idx+1, elementSettings, true
							}
						}
					}
				}
			}
		}
	}
	risk := maxParamSlotAttack(v)
	var score float32
	if isIdent {
		st.hasIdentifiers = true
		w.totals.identifiers++
		w.totals.identifierBytes += len(raw)
		m.shape, m.fit = fieldShape(v)
		m.risk = risk
		score = .01 + .02*risk
	} else {
		shape, fit := fieldShape(v)
		w.totals.observeShapeAt(&w.views, idx, locIdx, loc, name, shape, fit, risk)
		score = httpRegionScore(v, risk)
		baseScore := score
		if hasDelayed {
			if r := w.ranker; r != nil && len(r.trees) > 0 {
				if prob, ok := r.tryBandRank(v[:88], true); ok {
					score = regionPriority(prob, score)
				} else {
					if !r.canDeferSpectrum(v[:88]) {
						dsk.Write((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), false)
						hasDelayed = false
					}
					score = regionPriority(r.fullProbability(v[:88]), score)
				}
			}
		} else {
			score = rankFieldPrefix(w.ranker, v, score, nil, nil)
		}
		_ = baseScore
	}

	if w.trace != nil || w.wireTrace != nil {
		if hasDelayed {
			dsk.Write((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), false)
			hasDelayed = false
		}
		w.traceCommitted(idx, res, score, risk)
	}
	w.peak[locIdx] = max(w.peak[locIdx], score)
	if isIdent {
		if risk == 0 && !truncated && !partial && w.canSparseSkip() {
			w.zeroSignalSkipped++
			w.zeroSignalBytes += len(raw)
			return
		}
		if slot := w.identifiers.offer(idx, score, v, win, nil, nil); slot >= 0 {
			if hasDelayed {
				skOff, skLen, skPacked := dsk.KeyRef()
				if skLen > 0 {
					setFastDelayedSlot(&w.fastIdentLate, slot, fastDelayedSlot{
						zeroIdx:   -1,
						valSlot:   -1,
						sketchOff: skOff,
						sketchLen: skLen,
						width:     skPacked,
						active:    true,
						scalar:    false,
					})
				} else {
					dsk.Write((*[SketchDimCount]float32)(w.identifiers.fields[slot].prefix[SketchDimStart:SketchDimStart+SketchDimCount]), false)
					if slot < len(w.fastIdentLate) {
						w.fastIdentLate[slot].active = false
					}
				}
			} else if slot < len(w.fastIdentLate) {
				w.fastIdentLate[slot].active = false
			}
		}
		return
	}
	if w.context.active {
		liveSt := res.liveStats
		derivedPct := !res.Shared && (res.View == ragel.PercentView || res.View == ragel.FormView)
		if w.context.builder != nil || w.context.route != nil || w.context.telemetry.active ||
			(w.context.screen && liveSt != nil && liveSt.HasDecoded) {
			if hasDelayed {
				dsk.Write((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), false)
				hasDelayed = false
			}
			if w.context.builder != nil || w.context.route != nil {
				w.views.coldDirty = true
			}
			m.admitKey(name)
			w.context.fieldAt(idx, b.slots[idx], m, v, score, liveSt)
		} else if w.context.screen {
			if loc == LocHeader && name == "referer" && !truncated && res.liveAct.Available(ragel.TrackRaw) &&
				w.emitPayloadPlan != nil && res.liveAct.Flag(ragel.TrackRaw, w.emitPayloadPlan.flags.uriSchemeHTTP) {
				w.context.page = true
			}
			if risk >= minHTTPValueRisk {
				w.context.cues++
				hasNul := (liveSt != nil && (liveSt.NullBytes != 0 || (liveSt.HasDecoded && liveSt.NormByteMask[0]&1 != 0))) ||
					(derivedPct && lf.Derived.Mask[0]&1 != 0)
				if score >= minHTTPValueRank || risk >= .5 || hasNul {
					w.context.candidateCues++
				}
			} else if score >= minHTTPValueRank {
				w.context.conflict = true
			}
			if truncated {
				w.context.conflict, w.context.unresolvedConflict, w.context.structuralConflict = true, true, true
			}
		}
		if derivedPct && (lf.Derived.Mask[0]&1 != 0 || (liveSt != nil && (!liveSt.ValidUTF8 || liveSt.EvasionUnicodeHits >= 2))) {
			w.context.observeDerivedEncoding(idx, b.slots[idx], m, lf.Raw.Bytes, lf.Derived.Bytes, lf.Derived.Mask, liveSt)
		}
		if w.context.screen && liveSt != nil {
			w.observeActionBehavior(idx, b.slots[idx], loc, container, isIdent, fieldTruncated, liveSt, &res.liveAct, v)
		}
	}
	if w.canSparseSkip() && risk == 0 && score < minHTTPValueRank && !partial {
		liveClean := res.liveStats == nil || (res.liveStats.NullBytes == 0 && res.liveStats.Ctrls == 0 &&
			res.liveStats.ValidUTF8 && !res.liveStats.HasFences && res.liveStats.EvasionUnicodeHits == 0 &&
			(!res.liveStats.HasDecoded || res.liveStats.NormValidUTF8))
		summaryClean := res.liveSummary == nil || (!res.liveSummary.witnessThreat && res.liveSummary.witnessBehavior == 0)
		markHit := id.Part == plans.FlowHeaderValue && plans.HeaderAnomalyMarkHit(id.Property.Role, id.Property.ValueMask, lf.Raw.Mask)
		if liveClean && summaryClean && isCleanSparseZeroVector(v, id.Part, id.Property.Role, truncated, markHit) {
			if w.probe != nil && w.collectGlobal && !w.probe.isSparse(w.sparseActive) {
				w.probe.offer(idx, score, 0, len(raw), m, v, win)
			}
			w.recordSparseZeroValue(loc, len(raw), m.shape, m.fit, v, win)
			return
		}
	}
	if w.collectGlobal {
		if loc == LocCookie {
			w.activeCookieValues++
		}
		w.aggregate.shape.observe(&w.aggregate.evidence, &w.aggregate.hits, &w.aggregate.winMax, v, loc, risk, httpRegionScore(v, risk), win, w.values.globalPeaks)
	}
	slot, kept := w.offerTop(idx, score)
	if kept {
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		valSlot := -1
		if w.values.active {
			valSlot = w.values.reserve(slot, risk)
		}
		if hasDelayed {
			skOff, skLen, skPacked := dsk.KeyRef()
			if skLen > 0 {
				setFastDelayedSlot(&w.fastTopLate, slot, fastDelayedSlot{
					zeroIdx:   -1,
					valSlot:   int32(valSlot),
					sketchOff: skOff,
					sketchLen: skLen,
					width:     skPacked,
					active:    true,
					scalar:    false,
				})
			} else {
				dsk.Write((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), false)
				if slot < len(w.fastTopLate) {
					w.fastTopLate[slot].active = false
				}
			}
		} else if slot < len(w.fastTopLate) {
			w.fastTopLate[slot].active = false
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, win)
			} else {
				w.windows[slot] = win
			}
		}
		if valSlot >= 0 {
			var vm valueMeasures
			var vmPtr *valueMeasures
			if stLive := res.liveStats; stLive != nil && stLive.BytesTotal > 0 {
				vm.raw(stLive)
				if stLive.HasDecoded && stLive.NormLen > 0 {
					vm.normalized(stLive, res.liveAct)
				}
				vmPtr = &vm
			}
			m.admitKey(name)
			w.values.commit(valSlot, idx, v, loc, m, len(raw), false, vmPtr)
			if w.values.filtering && res.liveStats != nil {
				populateValueSlotWitnesses(&w.values.slots[valSlot], b.slots[idx], loc, container, isIdent, truncated, w.emitPayloadPlan, res.liveStats, &res.liveAct, res.liveSummary, v, w.context.screen)
			}
		}
	}
}

func (w *HTTPRegionWorkspace) spillShortGroups(refs []httpParamRef) {
	lg := &w.views.large
	lg.begin(refs, 256)
	if len(lg.entries) < httpShortGroupLimit*2 {
		lg.entries = make([]largeGroupEntry, httpShortGroupLimit*2)
		lg.groupFor = make([]uint32, httpShortGroupLimit*2)
	}
	s := w.views.short
	fields := w.views.fields
	for j := 0; j < httpShortGroupLimit; j++ {
		if fields[j].identifier {
			lg.groupFor[j] = 0
			continue
		}
		slot := uint32(s.groupFor[j])
		lg.groupFor[j] = slot
		if slot == uint32(j+1) {
			b := &lg.buckets[largeGroupHash(&fields[j], refs[j].name)&lg.mask]
			var head uint32
			if b.gen == lg.gen {
				head = b.head
			} else {
				b.gen = lg.gen
			}
			lg.entries[j] = largeGroupEntry{next: head, stats: s.entries[j].stats}
			b.head = slot
		}
	}
	w.short.refs = nil
	w.short.first = [httpShortGroupLimit]uint8{}
	w.shortDirty = false
	w.views.short = nil
	w.views.useLarge = true
}

func (w *HTTPRegionWorkspace) releaseInput() {
	w.emitReq = nil
	if w.emitStDirty {
		w.emitSt.reset()
		w.emitStDirty = false
	}
	if h := w.structure; h != nil {
		h.facts = ragel.SyntaxFacts{}
		h.readings = ragel.Interpretations{}
		if s := w.semantic; s != nil {
			s.facts = ragel.SyntaxFacts{}
			s.readings = ragel.Interpretations{}
			s.suffix = ragel.Interpretations{}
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
	if len(b.rawSlices) > 0 {
		clear(b.rawSlices)
		clear(b.sliceStack[:])
		b.rawSlices = b.rawSlices[:0]
	}
	clear(b.slots)
	b.slots = b.slots[:0]
	if w.views.short != nil {
		w.short.refs = nil
		clear(w.short.first[:])
		w.shortDirty = false
		w.views.short = nil
	} else if w.views.useLarge {
		w.views.large.refs = nil
		w.views.useLarge = false
	} else {
		clear(w.views.index.rows)
		w.views.index.refs, w.views.index.rows = nil, nil
		if len(w.views.groups) > 0 {
			clear(w.views.groups)
		}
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

// Count logical lanes, including shared occurrences. Fast scalar
// observations do not consume lanes. Match RegionScanner's batch size.
const httpScanLanes = 8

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

// findCrossLocationQueryFormConflict detects query-vs-form parameter collisions
// over committed b.slots using ragel.FieldBindings with zero steady-state allocations.
func findCrossLocationQueryFormConflict(pb *httpParamBatch) int {
	if pb.formBindings == nil {
		pb.formBindings = new(ragel.FieldBindings)
	}
	queries := pb.formBindings
	queries.Reset(len(pb.slots))
	defer queries.Reset(0)
	at, status := queries.FirstDifference(len(pb.slots), func(i int) (string, string, ragel.BindingRole) {
		if pb.views != nil && uint(i) < uint(len(pb.views.fields)) && pb.views.fields[i].identifier {
			return "", "", ragel.SkipBinding
		}
		field := &pb.slots[i]
		key := field.name
		if len(field.value) == 0 || len(key) == 0 || len(key) > maxPairIdentifier || key[0] == '_' {
			return "", "", ragel.SkipBinding
		}
		switch field.loc {
		case LocQuery:
			return key, field.value, ragel.PublishBinding
		case LocBody:
			if (pb.views == nil || uint(i) >= uint(len(pb.views.fields)) || pb.views.fields[i].container == httpForm) &&
				pairKeyForms.Classify(unsafeStrBytes(key)) == pairIdentifier {
				return key, field.value, ragel.CompareBinding
			}
		}
		return "", "", ragel.SkipBinding
	})
	if status != 0 {
		pb.stats.mark(HTTPFieldLimit)
	}
	return at + 1
}

func hasBadPairKeyMask(m *[4]uint64) bool {
	const (
		badKeyM0 = (1 << '<') | (1 << '>') | (1 << '%') | (1 << '\'') | (1 << '"') |
			(1 << '(') | (1 << ')') | (1 << ';') | (1 << ' ') | (1 << '+')
		badKeyM1 = (1 << ('\\' - 64)) | (1 << ('`' - 64))
	)
	return m[0]&badKeyM0 != 0 || m[1]&badKeyM1 != 0 || m[2]|m[3] != 0
}

func proveSplitAssignmentPair(name, val string, isForm bool) (HTTPBehavior, ragel.TrackKind) {
	var pbuf [512]byte
	n := copy(pbuf[:], name)
	if n+1+len(val) > len(pbuf) {
		return 0, 0
	}
	pbuf[n] = '='
	n++
	n += copy(pbuf[n:], val)
	pair := pbuf[:n]
	pm := computeBytePresenceMask(pair)
	if p := proveScalarMasked(pair, &pm); p.family != "" {
		if beh := scalarBehToHTTP(scalarBehCode(p.family)); beh != 0 &&
			(beh == HTTPBehaviorActiveMarkup || beh == HTTPBehaviorSQL || beh == HTTPBehaviorCommand ||
				beh == HTTPBehaviorTemplateProbe || beh == HTTPBehaviorSystemPath || beh == HTTPBehaviorHeaderBoundary ||
				beh == HTTPBehaviorQueryOperator) {
			return beh, ragel.TrackRaw
		}
	}
	if maskHas(&pm, '%') || (isForm && maskHas(&pm, '+')) {
		var dbuf [512]byte
		if dec, ok := singlePercentDecodeUTF8(pair, isForm, dbuf[:0]); ok && len(dec) >= 4 && len(dec) != len(pair) {
			dm := computeBytePresenceMask(dec)
			if p := proveScalarMasked(dec, &dm); p.family != "" {
				if beh := scalarBehToHTTP(scalarBehCode(p.family)); beh != 0 &&
					(beh == HTTPBehaviorActiveMarkup || beh == HTTPBehaviorSQL || beh == HTTPBehaviorCommand ||
						beh == HTTPBehaviorTemplateProbe || beh == HTTPBehaviorSystemPath || beh == HTTPBehaviorHeaderBoundary ||
						beh == HTTPBehaviorQueryOperator) {
					return beh, ragel.TrackDecoded
				}
			}
			if dm[2]|dm[3] != 0 {
				if p := foldedScalarProof(dec); p.family != "" {
					if beh := scalarBehToHTTP(scalarBehCode(p.family)); beh != 0 {
						return beh, ragel.TrackDecoded
					}
				}
			}
		}
	}
	return 0, 0
}
