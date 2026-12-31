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
	// Omitted fields never occupy a ranking slot. Retain their independent
	// evidence by physical identity, not by another field's eventual slot.
	omittedEvidence               FieldWitness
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
	protocolMemo                  *protocolColumnCache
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
	prefixes           [][88]float32
	late               []retainedSpectrum
	out                []HTTPRegion
	peak               [5]float32

	// Reusable per-request emit state (zero heap escape for selectHTTPRegionsInto).
	dispatch     func(HTTPDispatch)
	emitFn       func(*FieldResult)
	emitReq      []byte
	emitLim      ragel.RegionLimits
	emitSt       httpEmitState
	metadata     documentNames
	onRankCommit func(rankCommit)
	rankFacts    *rankFactSubscription
}

type httpEmitState struct {
	authorities      authorityCandidates
	headerMemo       *headerProjectionCache
	ranks            rankRun
	proto            httpProtocolFacts
	start            plans.RequestRecord
	method           string
	rawTarget        string
	pendingHeader    string
	pendingHeaderPar int
	pendingKey       string
	pendingKeyPar    int
	hasIdentifiers   bool
	bodyStarted      bool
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
	w.projectionStats = ProjectionStats{}
	w.zeroSignalValues = 0
	w.zeroSignalSkipped = 0
	w.zeroSignalBytes = 0
	w.zeroSigPeaks = [10]float32{}
	w.zeroSigSums = [8]float32{}
	w.zeroSigWindow = [8]float32{}
	w.activeCookieValues = 0
	w.zeroActiveRequest = false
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
	w.views.short = nil
	w.views.index.refs, w.views.index.rows = nil, nil
	if w.views.groups == nil {
		w.views.groups = make(map[httpGroup]httpGroupStats)
	} else {
		clear(w.views.groups)
	}
	w.totals = httpFieldTotals{}
	if w.execution != nil {
		w.execution = w.execution[:0]
	}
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
	w.budget.configureReserve(w.byteBudget, w.bulkSlots)
	b := &w.frame.batch
	b.init()
	b.slots = b.slots[:0]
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
	w.metadata.reset()

	if ragel.WorkEnabled && w.work != nil {
		w.work.begin(len(rawReq))
		defer w.work.close()
	}
	w.emitReq = rawReq
	w.emitLim = cfg.Limits
	w.emitSt = httpEmitState{proto: httpProtocolFacts{ingress: w.framing.UntrustedClientIPHeaders}}
	w.emitSt.headerMemo = w.headers.begin(w)
	w.omittedEvidence = FieldWitness{}
	if w.emitFn == nil {
		w.emitFn = w.emitHTTPRegionField
	}

	if err := w.bindRequest(); err != nil {
		return HTTPRegionReport{}, err
	}
	if err := plans.DocumentOptions(&w.session.session.cursor, w.framing.JSONContainers, w.framing.JSONBareKeys, w.framing.JSONSingleQuotes); err != nil {
		return HTTPRegionReport{}, err
	}
	if err := w.session.session.cursor.ConfigureExtent(ragel.ExtentOptions{RestorePlain: w.framing.RecoverPlaintextCoding && !w.framing.WireMessage, MaxOutput: w.budget.decodeBytes, Decoded: w.budget.contentDecoded || !w.context.screen && w.context.active}); err != nil {
		return HTTPRegionReport{}, err
	}
	if p := w.protocolMemo; p != nil {
		if err := w.session.session.cursor.ObserveEnvelope(p.acceptEnvelope); err != nil {
			return HTTPRegionReport{}, err
		}
	}
	w.session.session.consumer.attachments = &w.views
	w.session.session.consumer.layoutScreen = w.context.screen
	if w.rankFacts != nil {
		w.rankFacts.commit.output.ready = false
		w.session.session.consumer.capture = &w.rankFacts.commit
	}
	if w.collectGlobal || w.values.active || w.execution != nil || w.context.active {
		if w.values.captureColumn == nil {
			w.values.captureColumn = w.values.column.captureSpelling
		}
		w.session.session.consumer.valueFacts = w.values.captureColumn
	}
	w.emitSt.proto.delivery.screen = w.context.screen
	used, err := w.session.FeedIsolated(rawReq, true)
	if ragel.WorkEnabled && w.work != nil {
		w.work.closure(w.session.Coverage(), used)
	}
	if err != nil {
		return HTTPRegionReport{}, err
	}
	cov := w.session.Coverage()
	var source *httpBodySource
	if w.wireTrace != nil {
		source = &w.wireTrace.body
	}
	// No message was provided to the standalone selector. Still close
	// the flow, but there is no header whose framing could have failed.
	// A full detector must retain its missing-message diagnostic.
	if len(rawReq) != 0 || global {
		w.session.deliverExtent(&b.stats, used, len(rawReq), source)
	}
	proto := &w.emitSt.proto
	c := &w.session.session.cursor
	extent, controls := c.Extent(), c.ControlBits()
	tail := c.Remainder()
	proto.observeDelivery(extent, controls, tail)
	if ragel.WorkEnabled && w.work != nil && tail.Leading.Examined > 0 {
		w.work.add("trailing-prefix", LocBody, tail.Leading.Examined)
		v := ragel.WorkView{WorkOrigin: ragel.WorkOrigin{Field: -1, Role: uint16(plans.Opaque), Start: tail.Start, End: tail.Start + tail.Bytes, Mapped: true}}
		w.work.ledger.Visit(v, ragel.WorkOperation{Kind: 2}, 0, tail.Leading.Examined)
	}
	if p := proto.following; p.RawEnd > p.RawStart && w.context.active && w.context.screen &&
		(w.context.evidenceTier < 3 || w.context.evidence.Kind == HTTPBehaviorSmuggling) {
		w.commitWireWitness(LocBody, p)
	}
	proto.delivery.finish(extent, &b.stats)
	if w.context.screen {
		w.context.navigation = w.emitSt.authorities.resolve(proto)
	}
	w.budget.unsupportedLine = !w.emitSt.start.Supported(controls, w.framing.WireMessage)
	if w.framing.WireMessage && controls&(plans.HasLength|plans.HasTransfer) == 0 && extent.Open && extent.Input > 0 {
		b.stats.mark(HTTPBodyLengthMismatch)
	}
	method := w.emitSt.method
	rawTarget := w.emitSt.rawTarget
	hasIdentifiers := w.emitSt.hasIdentifiers
	b.stats.cookieContext(w.session.Context().Cookies)
	b.stats.InputFields = len(b.slots)
	b.stats.PayloadBytes = w.budget.used
	b.stats.Smuggling |= proto.smuggling
	b.stats.TrustHeaders |= proto.trust
	if proto.framingConflict {
		b.stats.mark(HTTPFramingConflict)
	}
	// An absent request has no standalone regions. A request detector
	// still needs the missing-input indication for the decision.
	if (len(rawReq) != 0 || global) && (proto.limited || !cov.Done || cov.Status&(ragel.Partial|ragel.Overflow|ragel.Truncated) != 0 || used != len(rawReq) || cov.Flow.Dropped != 0 || cov.Machine.Dropped != 0) {
		b.stats.Incomplete = true
	}
	w.metadata.finish(w.views.fields, !b.stats.Incomplete && b.stats.OmittedFields == 0)
	proto.request.project(&w.budget.block)

	w.zeroActiveRequest = w.sparseActive && w.keptValues == 0
	ranks := w.top.Finish()
	discarded, highest := w.top.Discarded()
	if w.sparseActive {
		discarded += w.zeroSignalSkipped
	}
	var nameRanks []ragel.RegionRank
	if hasIdentifiers {
		nameRanks = w.identifiers.finish(len(ranks), cfg.Selection.MaxK, &discarded, &highest)
	}
	if h := w.structure; h != nil {
		h.finish(ranks, nameRanks)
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
	if res.Identity.Origin != ragel.PhysicalOrigin {
		rawReq = w.session.session.cursor.ExtentMaterial()
	}
	lf := &res.Facts
	start, end := lf.RawStart, lf.RawEnd
	b := &w.frame.batch
	if !b.stats.validEnvelope(start, end, len(rawReq)) {
		return
	}
	raw := rawReq[start:end]
	text := unsafe.String(unsafe.SliceData(raw), len(raw))
	id := res.Identity
	v, ok := res.vectorPtr()
	st := &w.emitSt
	st.proto.observeRequest(res, v, ok)
	if ragel.WorkEnabled && w.work != nil && res.Signals.Record.Examined > 0 {
		// The leading reduction shares this field's original transitions.
		w.work.add("in-field-prefix", LocBody, res.Signals.Record.Examined)
	}
	if p := w.protocolMemo; p != nil {
		p.field(res)
	}
	if ragel.WorkEnabled && w.work != nil {
		w.work.receipt(res, ok)
	}
	w.observeTextField(res, lf, ok, ragel.IdentifyField(raw))
	if b.stats.rejectGap(res.State, ok) {
		return
	}
	var (
		reduction  headerScore
		calculated bool
		loc        ParamLocation
		name       string
		container  uint8
		isIdent    bool
	)
	switch id.Part {
	case plans.FlowMethod:
		st.start.MethodWidth = end - start
		if st.proto.method != "" {
			st.method = st.proto.method
		} else {
			st.method = text
		}
		return
	case plans.FlowProtocol:
		st.start.VersionOffset = start
		return
	case plans.FlowStatusCode, plans.FlowReason:
		return
	case plans.FlowHeaderName:
		st.pendingHeader, st.pendingHeaderPar = b.headerName(res, text, true, w.session.session.consumer.labelDisplay), id.Parent
		return
	case plans.FlowPartName, plans.FlowPartHeader:
		return
	case plans.FlowTarget:
		st.rawTarget = text
		if w.context.active {
			w.context.bindRoute(st.method, st.rawTarget)
		}
		if !st.proto.targetOperand(res) {
			return
		}
		loc, name = LocPath, "_uri_path"
	case plans.FlowHeaderValue:
		reduction, calculated = st.headerMemo.reduce(w, res, v)
		if !st.proto.admitHeader(res, v, w.context.screen) {
			return
		}
		loc = LocHeader
		if id.Parent == st.pendingHeaderPar {
			name = st.pendingHeader
		}
	case plans.FlowQueryName:
		st.pendingKey, st.pendingKeyPar = text, id.Parent
		loc, name = LocQuery, text
		isIdent = !id.Bare
	case plans.FlowQueryValue:
		loc = LocQuery
		if id.Parent == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowCookieName:
		st.pendingKey, st.pendingKeyPar = text, id.Parent
		loc, name = LocCookie, text
		isIdent = !id.Bare
	case plans.FlowCookieValue:
		loc = LocCookie
		if id.Parent == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowFormName:
		st.pendingKey, st.pendingKeyPar = text, id.Parent
		loc, name, container = LocBody, text, httpForm
		isIdent = !id.Bare
	case plans.FlowFormValue:
		loc, container = LocBody, httpForm
		if id.Parent == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowJSONName:
		loc, name, container = LocBody, text, httpJSON
		metadata := w.metadata.name(res)
		isIdent = !id.Bare && !metadata
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		loc, container = LocBody, httpJSON
		if id.Parent == id.Ordinal {
			name = "_json"
		}
		if res.KeyEnd > 0 && res.KeyStart >= 0 && res.KeyStart <= res.KeyEnd && res.KeyEnd <= start {
			name = unsafe.String(unsafe.SliceData(rawReq[res.KeyStart:res.KeyEnd]), res.KeyEnd-res.KeyStart)
		}
	case plans.FlowPartData:
		loc, container = LocBody, httpMultipart
		if res.Signals.Key.Spelling.Present && res.KeyStart >= 0 && res.KeyEnd >= res.KeyStart && res.KeyEnd <= res.Facts.RawStart {
			name = unsafe.String(unsafe.SliceData(rawReq[res.KeyStart:res.KeyEnd]), res.KeyEnd-res.KeyStart)
		}
		if res.Role == plans.PartFilename {
			name += "@filename"
		} else if res.Role == plans.PartExtendedName {
			name += "@filename*"
		}
	case plans.FlowBody, plans.FlowOpaque:
		switch res.Role {
		case plans.TrailerName:
			st.pendingHeader, st.pendingHeaderPar = text, id.Parent
			// The name alone owns this restriction. A value, even an
			// empty or omitted one, cannot change or erase its provenance.
			if st.proto.incident == framingIncident && w.context.screen && w.context.active && w.context.evidenceTier < 3 && !id.Discontinuous {
				w.commitWireWitness(LocHeader, FieldWitness{Identity: id, View: res.View, RawStart: start, RawEnd: end})
			}
			return
		case plans.TrailerValue:
			loc = LocHeader
			if id.Parent == st.pendingHeaderPar {
				name = st.pendingHeader
			}
		default:
			loc, name = LocBody, "_body"
		}
	default:
		return
	}

	if isIdent && res.identityOnly() {
		return
	}
	var kind HTTPBehavior
	var track ragel.TrackKind
	if ok && !id.Discontinuous && !isIdent && w.context.active && w.context.screen && w.context.evidenceTier < 3 {
		switch {
		case (loc == LocHeader || loc == LocCookie || res.Role == plans.TrailerName) && st.proto.incident != 0:
			switch st.proto.incident {
			case framingIncident:
				kind = HTTPBehaviorSmuggling
			case trustIncident:
				kind = HTTPBehaviorTrustHeaderPoison
			}
		case res.Signals.Listing:
			kind, track = HTTPBehaviorCommand, ragel.TrackRaw
		case res.Signals.Directory && (loc == LocQuery || loc == LocBody && (container == httpForm || container == httpJSON) || loc == LocCookie):
			kind, track = HTTPBehaviorSystemPath, res.Signals.DirectoryTrack
		case res.Signals.Callback:
			kind, track = HTTPBehaviorCallback, res.Signals.CallbackTrack
		}
	}
	if kind != 0 {
		w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Index: -1, Location: loc, Track: track}
		w.context.evidenceTier = 3
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
		w.omittedEvidence = FieldWitness{Identity: id, View: res.View, RawStart: start, RawEnd: end}
	}
	if w.emitLim.MaxRegions > 0 && len(b.slots) >= w.emitLim.MaxRegions {
		b.budget[locationIndex(loc)].partial = true
		b.stats.mark(HTTPFieldLimit)
		b.stats.OmittedFields++
		return
	}
	if loc == LocBody && !st.bodyStarted {
		st.bodyStarted = true
		if !id.Discontinuous && id.Origin == ragel.PhysicalOrigin && !w.budget.contentDecoded {
			w.budget.reserveBody(len(rawReq)-start, container == httpJSON || container == httpForm)
		}
	}
	if w.budget.maxBytes > 0 && len(raw) > w.budget.maxBytes-w.budget.used || w.budget.bulkField > 0 && len(raw) > w.budget.bulkField {
		if w.budget.bulkBusy {
			b.stats.mark(HTTPBulkBusy)
		}
		b.stats.OmittedFields++
		b.budget[locationIndex(loc)].partial = true
		b.stats.mark(HTTPPayloadLimit)
		return
	}

	if !ok && res.State != FieldEmpty {
		return
	}

	win := lf.Raw.Surface.Window
	if !res.Shared && res.View != ragel.RawView && lf.Derived.Surface.WindowKnown {
		win = lf.Derived.Surface.Window
	}

	idx := len(b.slots)
	b.slots = append(b.slots, httpParamRef{loc: loc, name: name, value: text})
	meta := res.parameterMeta(container, isIdent)
	if id.Part == plans.FlowJSONName {
		meta.component = httpNameOnly
	}
	if id.Part == plans.FlowJSONString {
		w.metadata.observe(res, idx, w.views.fields)
	}
	w.context.acceptColumnSyntax(idx, loc, &meta, res.Signals.Syntax)
	if w.context.active || w.values.active {
		w.values.recordReviewAnomaly(lf, loc, meta.keyFacts)
	}
	if w.budget.business != nil {
		w.budget.business.bindAlias(&meta.keyFacts, loc, name)
	}
	w.views.fields = append(w.views.fields, meta)
	w.budget.used += len(raw)
	if w.collectGlobal || w.values.active || w.execution != nil || w.context.active {
		if w.execution != nil {
			w.execution = append(w.execution, FieldExecution{})
		}
		var trace *FieldExecution
		if w.execution != nil {
			trace = &w.execution[idx]
		}
		limit := w.decodeLimit()
		// A plain, untransformed body can use the reserve. Nested records
		// and data requiring transport decoding keep their original limit.
		if id.Part == plans.FlowBody && !w.budget.contentDecoded && w.budget.bulkLimit != 0 && w.budget.maxBytes == w.budget.bulkLimit && !w.values.column.source.activity.Decoded {
			limit = w.budget.maxBytes
		}
		if w.values.column.source.apply(&w.views.fields[idx], trace, limit) {
			b.stats.mark(HTTPFieldDecodeLimit)
		}
	}

	if w.structure != nil {
		w.projectStructure(idx, loc, lf.Raw.Bytes)
	}
	risk := reduction.risk
	if !calculated {
		risk = maxParamSlotAttack(v)
	}
	var score float32
	var sparseRank bool
	if isIdent {
		st.hasIdentifiers = true
		w.totals.identifiers++
		w.totals.identifierBytes += len(raw)
		m := &w.views.fields[idx]
		m.shape, m.fit = fieldShape(v)
		m.risk = risk
		score = .01 + .02*risk
	} else {
		w.totals.observe(&w.views, idx, loc, name, v, risk)
		score = reduction.priority
		if !calculated {
			score = httpRegionScore(v, risk)
		}
		if w.collectGlobal {
			w.aggregate.shape.observe(&w.aggregate.evidence, &w.aggregate.hits, v, loc, risk, score, win, w.values.globalPeaks)
		}
		score, sparseRank = w.rankDelivered(res, idx, loc, &w.views.fields[idx], v, score)
	}

	if ragel.WorkEnabled && w.work != nil {
		w.work.dispatch(res, loc, ok, isIdent, sparseRank)
	}
	if sub := w.rankFacts; sub != nil {
		sub.publish(res, idx, loc, isIdent, score, win)
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceCommitted(idx, res, score, risk)
	}
	locIdx := locationIndex(loc)
	w.peak[locIdx] = max(w.peak[locIdx], score)
	if isIdent {
		slot := w.identifiers.offer(idx, score, v, win, nil, nil)
		if slot >= 0 && w.structure != nil {
			w.retainStructure(slot, idx, true)
		}
		return
	}
	if w.context.active {
		// Scalar claims require admission, but not a Top-K win. The
		// protocol can independently report an omitted header conflict.
		if w.context.screen && w.context.navigation.Kind == 0 && ok && res.State == FieldReady {
			w.emitSt.authorities.offer(w.values.column.destination, w.views.fields[idx].keyFacts, idx, loc)
		}
		if w.context.screen && w.context.evidenceTier < 3 && !isIdent {
			if r := w.values.column.relation; r.kind != 0 && r.admissible(v, res) {
				w.context.evidence = HTTPBehaviorEvidence{Kind: r.kind, Index: idx, Location: loc, Track: r.track}
				w.context.evidenceTier = 3
				if w.values.shadowing {
					w.values.basis = r.basis
				}
			}
		}
		if kind != 0 {
			w.context.evidence.Index = idx
			w.omittedEvidence = FieldWitness{}
		}
		var measures *ragel.StreamStats
		if w.values.column.width > 0 {
			measures = &w.values.column.stats
		}
		// The parser has already committed the body grammar. No content
		// type reparsing and no use of the preceding request's media.
		if container == httpForm {
			w.context.form = true
		}
		w.context.fieldAt(idx, b.slots[idx], &w.views.fields[idx], v, score, measures)
	}
	if w.values.active {
		w.values.column.staticPage = res.staticPage(&w.views.fields[idx], v)
	}
	w.commitRank(idx, loc, &w.views.fields[idx], v, win, score, risk)
}

func (w *HTTPRegionWorkspace) commitRank(idx int, loc ParamLocation, m *httpFieldMeta, v *PVec2x, win ragel.SyntaxWindow, score, risk float32) {
	if w.collectGlobal && loc == LocCookie {
		w.activeCookieValues++
	}
	slot, kept := w.top.Offer(idx, score)
	if lane := w.semantic; lane != nil && lane.values != nil {
		if kept {
			lane.values.acquire(lane, slot)
		} else if w.structure != nil && w.structure.index == idx {
			lane.facts, lane.readings, lane.suffix = w.structure.facts, w.structure.readings, w.structure.suffix
			lane.values.keep(w, -1, idx, score)
		}
	}
	if kept {
		if w.structure != nil {
			w.retainStructure(slot, idx, false)
			if lane := w.semantic; lane != nil && lane.values != nil && w.structure.index == idx {
				lane.values.keep(w, slot, idx, score)
			}
		}
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, win)
			} else {
				w.windows[slot] = win
			}
		}
		if w.values.active {
			if valSlot := w.values.reserve(slot, risk); valSlot >= 0 {
				facts := &w.values.column
				var shape *valueMeasures
				if facts.width > 0 {
					shape = &facts.measures
				}
				w.values.commit(valSlot, idx, v, loc, m, m.rawWidth, m.jointBinding, shape)
				facts.apply(&w.values.slots[valSlot], loc, m, v)
			}
		}
	}
}

func (w *HTTPRegionWorkspace) releaseInput() {
	w.emitReq = nil
	w.emitSt = httpEmitState{}
	if h := w.structure; h != nil {
		h.facts = ragel.SyntaxFacts{}
		h.readings = ragel.Interpretations{}
		h.suffix = ragel.Interpretations{}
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
	clear(b.slots)
	b.slots = b.slots[:0]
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

func (w *HTTPRegionWorkspace) commitWireWitness(loc ParamLocation, witness FieldWitness) {
	w.context.evidenceTier = 3
	w.context.evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorSmuggling, Index: -1, Location: loc, Track: ragel.TrackRaw}
	w.omittedEvidence = witness
}
