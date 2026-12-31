package secvec

import (
	"bytes"
	"math"
	"strconv"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Defer allocating the two large vectors per slot until field extraction
// and overflow selection establish the exact result size.
type httpParamRef struct {
	loc         ParamLocation
	name, value string
}

type httpParamBatch struct {
	keyPlan           *parameterKeys
	signals           httpKeySignals
	countSlots        []int
	cookieProjections uint8
	// An optional region consumer takes the framed spans before legacy
	// overflow selection and pooling. Its own budgets apply across locations.
	regions             *httpRegionBudget
	stats               HTTPScanStats
	cookies             int
	budget              [5]overflowBudget
	current             httpFieldMeta
	views               *httpParamViews
	formHint            bool
	jsonLDKnown, jsonLD bool
	wireIntegrity       httpWireIntegrityState
	slots               []httpParamRef
	arena               [2048]byte
	arenaUsed           int
	spill               []byte
}

func (b *httpParamBatch) init() {
	if b.slots == nil {
		b.slots = make([]httpParamRef, 0, 16)
	}
	b.signals = 0
	b.countSlots = b.countSlots[:0]
	b.cookies = 0
	b.cookieProjections = 0
	b.jsonLDKnown, b.jsonLD = false, false
	b.budget = [5]overflowBudget{}
	b.current = httpFieldMeta{}
	b.arenaUsed = 0
	b.spill = b.spill[:0]
	b.wireIntegrity.reset()
}

func (b *httpParamBatch) allocScratch(n int) []byte {
	if n <= 0 {
		return nil
	}
	if n <= len(b.arena)-b.arenaUsed {
		end := b.arenaUsed + n
		s := b.arena[b.arenaUsed:end:end]
		b.arenaUsed += n
		return s
	}
	// Already published slices stay on their old backing arrays.
	// Start a fresh chunk on growth and retain only the largest one
	// across batches. Owned dissections must never borrow the spill.
	if b.regions != nil && n <= maxHTTPSpill {
		start := len(b.spill)
		if start+n > cap(b.spill) && cap(b.spill) < maxHTTPSpill {
			size := max(4096, 2*n, 2*cap(b.spill))
			b.spill = make([]byte, 0, min(size, maxHTTPSpill))
			start = 0
		}
		if end := start + n; end <= cap(b.spill) {
			b.spill = b.spill[:end]
			return b.spill[start:end:end]
		}
	}
	return make([]byte, n)
}

const maxHTTPSpill = 64 << 10

// A decoder can borrow the batch arena only for a region report.
// Reserve disjoint capacity even when it returns a prefix. Appending to
// one decoded value must never overwrite another field or trailer.
func (b *httpParamBatch) decodeSpace(n int) []byte {
	if b != nil && b.regions != nil && n > 0 {
		return b.allocScratch(n)[:0]
	}
	return make([]byte, 0, n)
}

// Region reports borrow the input and workspace until the next call. Body
// decoders finish writing before framing starts. Owned dissections must copy
// even when a field happens to be backed by the original request.
func (b *httpParamBatch) fieldString(raw []byte) string {
	if b.regions != nil {
		return unsafe.String(unsafe.SliceData(raw), len(raw))
	}
	return string(raw)
}

// A contiguous body fold has a monotone source map. It is never
// available for compressed, chunked or otherwise transformed requests.
type httpFoldTrace struct {
	original *ragel.SpellingTape // exact substitutions, no borrowed source bytes
	enabled  bool
	base     int
	entity   []byte
	offsets  []int32
}
type httpRegionBudget struct {
	valueDetails                        rankedValueDetails
	fold                                httpFoldTrace
	framing                             HTTPFramingOptions
	checkEnvelope, unsupportedLine      bool
	unfoldFailed                        bool
	jsonBoundariesOnly                  bool
	screen, reportFramed, policyFramed  bool
	markerBytes                         uint8
	timingHost                          []byte
	timingSeen                          bool
	publishedBytes                      int
	contentDecoded, inlineName          bool
	activeUpload, uploadMarkup          bool
	recordReserve                       bool
	bulkSlots                           chan struct{}
	bulkHeld, bulkBusy                  bool
	business                            *httpVariableIndex
	dotQuote, arguments, fullTrackProof bool
	ambiguousPrompt, historyReport      bool
	positions, jsonRoot, jsonRPC        bool
	flatObject                          bool // every key of a single root object owns an admitted value
	memberPart                          bool
	members                             memberObservation
	indexReplacement                    int
	memberReplacement                   int
	descriptorWitness                   int
	memberDecoded, memberVisual         bool
	declaredCT                          string
	rpc                                 rpcFormat
	grpcCoding, connectCoding           rpcCoding
	// Length of the actual final path component and its one-based
	// field ordinal if the normalizer admitted it as a dynamic value.
	pathLeaf, pathField       int
	decodeBytes               int
	bulkLimit, bulkField      int
	maxFields, maxBytes, used int
	source                    *httpBodySource
	block                     [40]float32
}

func (b *httpParamBatch) skipRegion(loc ParamLocation, size int) bool {
	r := b.regions
	var issue HTTPScanIssue
	if r.maxFields > 0 && len(b.slots) >= r.maxFields {
		issue |= HTTPFieldLimit
	}
	if r.maxBytes > 0 && size > r.maxBytes-r.used || r.bulkField > 0 && size > r.bulkField {
		issue |= HTTPPayloadLimit
	}
	if issue != 0 {
		b.stats.OmittedFields++
		b.stats.mark(issue)
		b.budget[locationIndex(loc)].partial = true
		return true
	}
	return false
}

func (b *httpParamBatch) addBytes(loc ParamLocation, name, valStr string, embedRaw []byte) {
	if b.regions != nil {
		if b.skipRegion(loc, len(embedRaw)) {
			b.sweepOmittedSentinel(embedRaw)
			return
		}
		b.regions.used += len(embedRaw)
	}
	b.slots = append(b.slots, httpParamRef{loc, name, valStr})
	if keys := b.keyPlan; keys != nil {
		keys.register(len(valStr) > 0 && len(valStr) == len(embedRaw) && unsafe.StringData(valStr) == unsafe.SliceData(embedRaw))
	}
	if b.views != nil {
		fields := b.views.fields
		idx := len(fields)
		if idx < cap(fields) {
			fields = fields[:idx+1]
			fields[idx] = b.current
		} else {
			fields = append(fields, b.current)
		}
		b.views.fields = fields
		meta := &fields[idx]
		b.admitName(meta, loc, name)
		meta.rawWidth = len(embedRaw)
		meta.valueWidth = len(valStr)
		meta.sameRawValue = len(valStr) > 0 && len(valStr) == len(embedRaw) && unsafe.StringData(valStr) == unsafe.SliceData(embedRaw)
		meta.prePairEq = meta.component == httpPair && len(embedRaw) == len(name)+1+len(valStr) && len(name) > 0 && len(valStr) > 0 && embedRaw[len(name)] == '='
		if meta.headerRef != 0 && loc == LocHeader && name == "referer" {
			if c := b.views.headerReference(meta); c != nil && c.end-c.start == len(embedRaw) {
				meta.wireForm = formChecked | c.scheme
			}
		}
		meta.truncated = meta.truncated || loc == LocBody && meta.container != httpForm && meta.container != httpJSON && len(embedRaw) > len(valStr)
		if b.regions != nil && b.regions.screen && !meta.identifier && meta.component == httpValueOnly && len(embedRaw) >= 3 {
			meta.argument = 0
			if (loc != LocHeader && loc != LocPath || len(embedRaw) >= 32 && embedRaw[0] >= '0' && embedRaw[0] <= '9') &&
				(loc != LocBody || meta.container == httpForm || meta.container == httpJSON) {
				meta.argument = argumentCandidate(loc, meta, embedRaw)
			}
			if meta.argument != 0 {
				b.regions.arguments = true
				if loc == LocHeader || loc == LocCookie && meta.argument != ragel.SyntaxJSON || meta.boundEvent {
					b.regions.fullTrackProof = true
				}
			} else if b.regions.business != nil && (loc == LocBody || loc == LocQuery) && selectionPrefix(valStr, meta) {
				meta.selectionStart = true
				// Select the token plan only for requests with a possible
				// named operation. A configured alias may supply the key.
				b.regions.arguments = true
			}
		}
	}
}

// ParamLocation identifies where a parameter was extracted in an HTTP message.
type ParamLocation string

const (
	LocPath   ParamLocation = "path"
	LocQuery  ParamLocation = "query"
	LocBody   ParamLocation = "body"
	LocHeader ParamLocation = "header"
	LocCookie ParamLocation = "cookie"
)

func encodeParamLocation(loc ParamLocation) float32 {
	switch loc {
	case LocPath:
		return 0.20
	case LocQuery:
		return 0.40
	case LocBody:
		return 0.60
	case LocHeader:
		return 0.80
	case LocCookie:
		return 1.00
	default:
		return 0.00 // Whole-flow aggregate
	}
}

// ParamSlot holds a single extracted HTTP parameter along with both its 64d PVec
// and its HTTP-context-enriched 128d PVec2x (where Vec2x.ToPVec() == Vec).
type ParamSlot struct {
	Location ParamLocation `json:"location"`
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Vec      PVec          `json:"vec"`
	Vec2x    PVec2x        `json:"vec_2x"`
}

// FlowMeta supplies optional out-of-band HTTP telemetry (e.g. measured round-trip latency).
type FlowMeta struct {
	LatencyMs float64
}

// FlowDissection contains the structured parse of an HTTP Request/Response pair,
// every extracted parameter's PVec(64) and HTTP-aware PVec2x(128), the pooled 64d
// AggPayloadVec, and the unified 128d whole-transaction PVec2x.
type FlowDissection struct {
	Method           string      `json:"method"`
	RawPath          string      `json:"raw_path"`
	EndpointTemplate string      `json:"endpoint_template"`
	Host             string      `json:"host,omitempty"`
	StatusCode       int         `json:"status_code"`
	ContentType      string      `json:"content_type"`
	RespContentType  string      `json:"resp_content_type"`
	Params           []ParamSlot `json:"params"`
	AggPayloadVec    PVec        `json:"agg_payload_vec"`
	Vec2x            PVec2x      `json:"vec_2x"` // Unified 128d flow vector (Vec2x.ToPVec() == AggPayloadVec)
}

// EmbedRequest2x computes the 128d PVec2x for a standalone raw HTTP request.
func EmbedRequest2x(rawReq []byte) PVec2x {
	return DissectHTTP(rawReq, nil, FlowMeta{}).Vec2x
}

// EmbedResponse2x computes the 128d PVec2x for a standalone raw HTTP response.
func EmbedResponse2x(rawResp []byte) PVec2x {
	return DissectHTTP(nil, rawResp, FlowMeta{}).Vec2x
}

// EmbedHTTP2x computes the 128d PVec2x for a raw HTTP request + response transaction.
func EmbedHTTP2x(rawReq, rawResp []byte, meta FlowMeta) PVec2x {
	return DissectHTTP(rawReq, rawResp, meta).Vec2x
}

// EmbedFlow is an alias for EmbedHTTP2x returning the unified 128d PVec2x.
func EmbedFlow(rawReq, rawResp []byte, meta FlowMeta) PVec2x {
	return DissectHTTP(rawReq, rawResp, meta).Vec2x
}

// httpTokenSketch streams route, header, and JSON schema tokens directly into the 8-bucket
// signed FNV-1a sketch [120..127] on the stack with zero string concatenations or slice allocations,
// producing bit-identical values to the legacy []string accumulator.
type httpTokenSketch struct {
	acc [Dim2xHTTPSketchCount]float32
}

// HTTPTokenCoordinate projects a committed prefixed token hash onto the
// signed HTTP sketch. The returned index is relative to the sketch.
func HTTPTokenCoordinate(h uint64) (index int, sign float32) {
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 31
	index = int(h & (Dim2xHTTPSketchCount - 1))
	if h&(1<<7) != 0 {
		return index, -1
	}
	return index, 1
}

func (s *httpTokenSketch) recordHash(h uint64) {
	index, sign := HTTPTokenCoordinate(h)
	s.acc[index] += sign
}

func (s *httpTokenSketch) addStr(tok string) {
	var h uint64 = 0xcbf29ce484222325
	for i := 0; i < len(tok); i++ {
		h = (h ^ uint64(tok[i])) * 0x100000001b3
	}
	s.recordHash(h)
}

func (s *httpTokenSketch) addBytes(tok []byte) {
	var h uint64 = 0xcbf29ce484222325
	for i := 0; i < len(tok); i++ {
		h = (h ^ uint64(tok[i])) * 0x100000001b3
	}
	s.recordHash(h)
}

func (s *httpTokenSketch) addPrefixStr(prefix, rest string) {
	var h uint64 = 0xcbf29ce484222325
	for i := 0; i < len(prefix); i++ {
		h = (h ^ uint64(prefix[i])) * 0x100000001b3
	}
	for i := 0; i < len(rest); i++ {
		h = (h ^ uint64(rest[i])) * 0x100000001b3
	}
	s.recordHash(h)
}

func (s *httpTokenSketch) addPrefixRoute(prefix, method, target string) {
	var h uint64 = 0xcbf29ce484222325
	for i := 0; i < len(prefix); i++ {
		h = (h ^ uint64(prefix[i])) * 0x100000001b3
	}
	for i := 0; i < len(method); i++ {
		h = (h ^ uint64(method[i])) * 0x100000001b3
	}
	h = (h ^ uint64(' ')) * 0x100000001b3
	for i := 0; i < len(target); i++ {
		h = (h ^ uint64(target[i])) * 0x100000001b3
	}
	s.recordHash(h)
}

func (s *httpTokenSketch) label(r *FieldResult) {
	if l := &r.Signals.label; l.Present {
		s.recordHash(l.Hash)
	}
}

// A label is presentation data, never an input to a new matcher. Borrow
// only the workspace copy, not the next field's transient observation.
func (b *httpParamBatch) headerName(r *FieldResult, original string, borrow bool, display string) string {
	l := &r.Signals.label
	if !l.Present {
		return original
	}
	if !l.Shown {
		if display != "" {
			return display
		}
		return original
	}
	if !borrow {
		return string(l.Display[:l.Size])
	}
	dst := b.allocScratch(int(l.Size))
	copy(dst, l.Display[:l.Size])
	return unsafe.String(unsafe.SliceData(dst), len(dst))
}
func (s *httpTokenSketch) finish(dst []float32) {
	var normSq float64
	for i := 0; i < Dim2xHTTPSketchCount; i++ {
		x := s.acc[i]
		dst[i] = x
		normSq += float64(x * x)
	}
	if normSq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(normSq))
		for i := 0; i < Dim2xHTTPSketchCount; i++ {
			dst[i] *= inv
		}
	} else {
		for i := 0; i < Dim2xHTTPSketchCount; i++ {
			dst[i] = 0
		}
	}
}

func trimASCIISpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}

func nextHTTPLine(rem []byte) (line, rest []byte) {
	nl := bytes.IndexByte(rem, '\n')
	if nl < 0 {
		line = rem
		rest = nil
	} else {
		line = rem[:nl]
		rest = rem[nl+1:]
	}
	for len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line, rest
}

// FlowWorkspace owns a reusable HTTP dissection and its backing storage. Its zero
// value is ready for use. Set Meta before a call to include flow timing.
type FlowWorkspace struct {
	exchange httpFlowEvidence
	Meta     FlowMeta
	result   FlowDissection
	params   []ParamSlot
	request  []byte
	scratch  httpFlowScratch
	views    httpParamViews
}

type httpFlowScratch struct {
	path                  *pathDelivery
	call                  messageDelivery
	onRequest, onResponse func(*FieldResult)
	onColumn              func(ragel.FlowOutput, bool)
	borrowed              []ParamSlot
	session               FieldSession
	batch                 httpParamBatch
	endpoint              []byte
}

var flowScratchPool = sync.Pool{New: func() any { return new(httpFlowScratch) }}

// DissectHTTPInto returns a workspace-owned result. Consume its slices and strings
// before reusing the workspace. Separate goroutines need separate workspaces.
// A nil workspace creates a fresh result.
func DissectHTTPInto(rawReq, rawResp []byte, ws *FlowWorkspace) *FlowDissection {
	if ws == nil {
		ws = new(FlowWorkspace)
	}
	clear(ws.params)
	ws.result = FlowDissection{}
	var reqStr string
	if len(rawReq) <= 4096 {
		ws.request = append(ws.request[:0], rawReq...)
		reqStr = unsafe.String(unsafe.SliceData(ws.request), len(ws.request))
	}
	dissectHTTP(rawReq, rawResp, ws.Meta, reqStr, &ws.result, &ws.scratch, ws.params[:0], true)
	if len(ws.result.Params) > 0 {
		ws.params = ws.result.Params
	}
	return &ws.result
}

// DissectHTTP frames the request and response, batches disjoint HTTP regions
// and parameter payloads, preserves both PVec(64) and PVec2x(128),
// and produces the unified whole-flow PVec2x(128) where Vec2x.ToPVec() == AggPayloadVec.
func DissectHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowDissection {
	return dissectHTTPOwned(rawReq, rawResp, meta, nil)
}

func dissectHTTPOwned(rawReq, rawResp []byte, meta FlowMeta, views *httpParamViews) FlowDissection {
	return dissectHTTPColumns(rawReq, rawResp, meta, views, nil)
}

func dissectHTTPColumns(rawReq, rawResp []byte, meta FlowMeta, views *httpParamViews, keys *parameterKeys) FlowDissection {
	var fd FlowDissection
	sc := flowScratchPool.Get().(*httpFlowScratch)
	var reqStr string
	if len(rawReq) <= 4096 {
		reqStr = string(rawReq)
	}
	sc.batch.views = views
	sc.batch.keyPlan = keys
	dissectHTTP(rawReq, rawResp, meta, reqStr, &fd, sc, nil, false)
	sc.batch.views = nil
	sc.batch.keyPlan = nil
	flowScratchPool.Put(sc)
	return fd
}

// messageDelivery is live for one borrowed message only. The callbacks
// are stable workspace methods; the consumer never retains a closure
// over the request or a previous caller's result.
type messageDelivery struct {
	rawReq, rawResp                 []byte
	reqStr                          string
	result                          FlowDissection
	params                          []ParamSlot
	borrow                          bool
	exchange                        httpFlowEvidence
	proto                           httpProtocolFacts
	pendingHeader, pendingKey       string
	pendingHeaderPar, pendingKeyPar int
	column                          fieldProvenance
}

// A returned spelling belongs to the caller's result, never to the
// request buffer or a reused transform arena. A workspace snapshot and
// a physical occurrence have the same coordinates, so keep offsets.
func occurrenceText(base []byte, owned string, start, end int) ([]byte, string) {
	raw := base[start:end:end]
	if len(owned) == len(base) {
		return raw, owned[start:end]
	}
	return raw, string(raw)
}

func (sc *httpFlowScratch) receiveRequest(res *FieldResult) {
	call := &sc.call
	rawReq, reqStr, fd, proto, pBatch, exchange := call.rawReq, call.reqStr, &call.result, &call.proto, &sc.batch, &call.exchange
	sketch := &exchange.sketch
	if res.Identity.Origin != ragel.PhysicalOrigin {
		rawReq, reqStr = sc.session.session.cursor.ExtentMaterial(), ""
	}

	f := &res.Facts
	if !sc.batch.stats.validEnvelope(f.RawStart, f.RawEnd, len(rawReq)) {
		return
	}
	raw, text := occurrenceText(rawReq, reqStr, f.RawStart, f.RawEnd)
	id := res.Identity
	v, ok := res.vectorPtr()
	proto.observeRequest(res, v, ok)
	rejected := false
	if res.physicalColumn {
		// Keep the missing expression visible. The parameter column
		// belongs to the wire view and is never used for regional rank.
		sc.batch.stats.mark(HTTPExpressionLimit)
		v, ok = (*PVec2x)(&res.Projection.Vector), true
	} else {
		rejected = sc.batch.stats.rejectGap(res.State, ok)
		if rejected && id.Part != plans.FlowTarget {
			return
		}
	}
	switch id.Part {
	case plans.FlowMethod:
		if proto.method != "" {
			fd.Method = proto.method
		} else {
			fd.Method = text
		}
		if proto.method != "" {
			sketch.addPrefixStr("M:", proto.method)
		} else {
			sketch.label(res)
		}
		sc.endpoint = append(sc.endpoint[:0], fd.Method...)
		sc.endpoint = append(sc.endpoint, ' ')
		return
	case plans.FlowProtocol:
		return
	case plans.FlowHeaderName:
		call.pendingHeader, call.pendingHeaderPar = pBatch.headerName(res, text, call.borrow, sc.session.session.consumer.labelDisplay), id.Parent
		sketch.label(res)
		return
	case plans.FlowPartName, plans.FlowPartHeader:
		return
	case plans.FlowTarget:
		// Geometry is independently committed, even when end-of-stream
		// prevents action completion. Never send the missing row to a scorer.
		route := &res.Signals.Route
		pBatch.wireIntegrity.path.facts = route.Facts
		if budget := pBatch.regions; budget != nil {
			budget.pathField = route.Projection.LeafField
			budget.pathLeaf = route.Projection.LeafWidth
			budget.used += route.Projection.FieldBytes
		}
		fd.RawPath = text
		if !res.Signals.Route.Complete {
			sc.endpoint = append(sc.endpoint[:min(len(sc.endpoint), len(fd.Method)+1)], raw...)
		}
		if call.borrow {
			fd.EndpointTemplate = unsafe.String(unsafe.SliceData(sc.endpoint), len(sc.endpoint))
		} else {
			fd.EndpointTemplate = string(sc.endpoint)
		}
		sketch.label(res)
	}
	if rejected {
		return
	}

	var (
		loc       ParamLocation
		name      string
		container uint8
	)
	switch id.Part {
	case plans.FlowTarget:
		route := &res.Signals.Route
		if !retainPathEnvelope(route) {
			return
		}
		loc, name = LocPath, "_uri_path"
	case plans.FlowHeaderValue:
		switch id.Property.Role {
		case plans.HeaderHost:
			fd.Host = text
		case plans.HeaderContentType:
			fd.ContentType = text
		}
		// The parameter API keeps ordinary Origin authorities in the
		// protocol columns. Independent field alarms, malformed references
		// and every detector subscription remain live.
		if res.Signals.Line.CanonicalOrigin && id.Property.Role == plans.HeaderOrigin && res.Signals.PropertyTags == 0 && !res.Signals.Callback && proto.incident == 0 && res.Facts.Status == 0 && !id.Discontinuous && v != nil && maxParamSlotAttack(v) == 0 {
			return
		}
		if !proto.admitHeader(res, v, pBatch.regions != nil && pBatch.regions.screen) {
			return
		}
		loc = LocHeader
		if id.Parent == call.pendingHeaderPar {
			name = call.pendingHeader
		}
	case plans.FlowQueryName:
		call.pendingKey, call.pendingKeyPar = text, id.Parent
		if !id.Bare {
			return
		}
		loc, name = LocQuery, text
	case plans.FlowQueryValue:
		loc = LocQuery
		if id.Parent == call.pendingKeyPar {
			name = call.pendingKey
		}
	case plans.FlowCookieName:
		call.pendingKey, call.pendingKeyPar = text, id.Parent
		if !id.Joined {
			// Unassigned members are evidence for the detector, not
			// value occurrences for the public parameter API.
			if !id.Bare || pBatch.views != nil {
				return
			}
			loc, name = LocCookie, text
		} else {
			if !res.HasItem || res.Item.Equal <= f.RawStart || res.Item.Equal >= f.RawEnd {
				pBatch.stats.mark(HTTPFieldDecodeLimit)
				return
			}
			loc, name = LocCookie, text[:res.Item.Equal-f.RawStart]
		}
	case plans.FlowCookieValue:
		if pBatch.views != nil && (!res.HasItem || res.Item.Equal <= res.Item.Start) {
			return
		}
		loc = LocCookie
		if id.Parent == call.pendingKeyPar {
			name = call.pendingKey
		}
	case plans.FlowFormName:
		call.pendingKey, call.pendingKeyPar = text, id.Parent
		if !id.Bare {
			return
		}
		loc, name, container = LocBody, text, httpForm
	case plans.FlowFormValue:
		loc, container = LocBody, httpForm
		if id.Parent == call.pendingKeyPar {
			name = call.pendingKey
		}
	case plans.FlowJSONName:
		sketch.label(res)
		return
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		if id.Part == plans.FlowJSONLiteral && res.Exact != 0 {
			return
		}
		loc, container = LocBody, httpJSON
		if res.KeyEnd > 0 && res.KeyStart >= 0 && res.KeyStart <= res.KeyEnd && res.KeyEnd <= f.RawStart {
			_, name = occurrenceText(rawReq, reqStr, res.KeyStart, res.KeyEnd)
		}
	case plans.FlowPartData:
		loc, container = LocBody, httpMultipart
		if res.Signals.Key.Spelling.Present && res.KeyStart >= 0 && res.KeyEnd >= res.KeyStart && res.KeyEnd <= res.Facts.RawStart {
			_, name = occurrenceText(rawReq, reqStr, res.KeyStart, res.KeyEnd)
		}
		if res.Role == plans.PartFilename {
			name += "@filename"
		} else if res.Role == plans.PartExtendedName {
			name += "@filename*"
		}
	case plans.FlowBody, plans.FlowOpaque:
		switch res.Role {
		case plans.TrailerName:
			call.pendingHeader, call.pendingHeaderPar = text, id.Parent
			return
		case plans.TrailerValue:
			loc = LocHeader
			if id.Parent == call.pendingHeaderPar {
				name = call.pendingHeader
			}
		default:
			loc, name = LocBody, "_body"
		}
	default:
		return
	}

	if !ok && res.State != FieldEmpty {
		return
	}

	sc.submitOccurrence(res, v, loc, name, text, container)
}

func (sc *httpFlowScratch) submitOccurrence(res *FieldResult, v *PVec2x, loc ParamLocation, name, text string, container uint8) {
	call, pBatch := &sc.call, &sc.batch
	// Only model occurrences contribute to parameter accounting. Envelope
	// metadata, source delimiters and a second spelling are not more rows.
	// Public parameter embeddings retain source moments, even when the
	// model used a shorter measured spelling. Do not mutate a shared row.
	// A raw message body is itself the model document. Its distribution
	// belongs to the same reduced spelling as its segment statistics.
	if res.Identity.Part != plans.FlowBody && res.Spelling.SourceMeasured && res.Spelling.SourceWidth == len(text) {
		row := *v
		projector.RestoreDistribution((*[128]float32)(&row), res.Spelling)
		v = &row
	}
	admitted, over := pBatch.retainOccurrence(res, loc, container, len(text), v)
	if !admitted {
		return
	}
	if k := pBatch.keyPlan; k != nil {
		k.admit(len(text), loc != LocHeader)
		if res.Identity.Extended && k.sources[len(k.sources)-1] != keyMissing {
			k.sources[len(k.sources)-1] = keyUnspaced
		}
	}
	pBatch.slots = append(pBatch.slots, httpParamRef{loc: loc, name: name, value: text})
	call.params = append(call.params, ParamSlot{
		Location: loc,
		Name:     name,
		Value:    text,
		Vec2x:    *v,
		Vec:      v.ToPVec(),
	})
	if pBatch.views != nil {
		meta := res.parameterMeta(container, false)
		meta.overflow = over
		if loc == LocPath {
			meta.keyFacts = pathBinding
		}
		call.column.attach(&meta)
		pBatch.views.fields = append(pBatch.views.fields, meta)
	}
}
func (sc *httpFlowScratch) receiveResponse(res *FieldResult) {
	call := &sc.call
	rawResp, fd, proto, sketch := call.rawResp, &call.result, &call.proto, &call.exchange.sketch

	if res.Identity.Origin != ragel.PhysicalOrigin {
		rawResp = sc.session.session.cursor.ExtentMaterial()
	}
	f := &res.Facts
	if !sc.batch.stats.validEnvelope(f.RawStart, f.RawEnd, len(rawResp)) {
		return
	}
	_, text := occurrenceText(rawResp, "", f.RawStart, f.RawEnd)
	id := res.Identity
	_, ok := res.vectorPtr()
	proto.observeSetCookie(res, &sc.batch.stats)
	proto.observeResponse(res)
	if sc.batch.stats.rejectGap(res.State, ok) {
		return
	}
	switch id.Part {
	case plans.FlowStatusCode:
		status := proto.response.status
		fd.StatusCode = status
		sClass := status / 100
		if sClass >= 0 && sClass <= 9 {
			var sTok [5]byte
			sTok[0], sTok[1], sTok[2], sTok[3], sTok[4] = 'S', ':', byte('0'+sClass), 'x', 'x'
			sketch.addBytes(sTok[:])
		} else {
			sketch.addStr("S:" + strconv.Itoa(sClass) + "xx")
		}
	case plans.FlowHeaderName:
		sketch.label(res)
	case plans.FlowHeaderValue:
		if id.Property.Role == plans.HeaderContentType {
			fd.RespContentType = text
		}
	}
}
func dissectHTTP(rawReq, rawResp []byte, meta FlowMeta, reqStr string, fd *FlowDissection, sc *httpFlowScratch, params []ParamSlot, borrow bool) {
	sc.batch.stats = HTTPScanStats{InputBytes: len(rawReq) + len(rawResp)}
	var httpBlock [40]float32 // Maps directly onto PVec2x[88..127]

	if sc.onRequest == nil {
		sc.onRequest = sc.receiveRequest
		sc.onResponse = sc.receiveResponse
		sc.onColumn = sc.call.column.observe
	}
	if borrow && params == nil {
		clear(sc.borrowed)
		params = sc.borrowed
	}
	call := &sc.call
	*call = messageDelivery{rawReq: rawReq, rawResp: rawResp, reqStr: reqStr, borrow: borrow, params: params[:0]}
	exchange, proto := &call.exchange, &call.proto
	exchange.requestBytes = len(rawReq)
	exchange.hasResponse = len(rawResp) > 0
	exchange.meta = meta
	request, response := &exchange.request, &exchange.response
	target := &call.result
	pBatch := &sc.batch
	clear(pBatch.slots)
	pBatch.slots = pBatch.slots[:0]
	pBatch.init()
	proto.delivery.screen = pBatch.regions != nil && pBatch.regions.screen
	if len(rawReq) > 0 {
		sc.endpoint = sc.endpoint[:0]
		// All dissection variants consume the same occurrence spellings.
		// Observing parameter rows must not select a different parser.
		if err := sc.session.session.bindPtr(compiledParameterPlan, plans.FlowRequest, 0, sc.onRequest); err == nil {
			sc.session.session.consumer.dissect = true
			sc.session.session.consumer.endpoint = &sc.endpoint
			sc.session.session.consumer.layoutScreen = pBatch.regions != nil && pBatch.regions.screen
			if pBatch.views != nil {
				sc.session.session.consumer.valueFacts = sc.onColumn
				sc.session.session.consumer.attachments = pBatch.views
				pBatch.views.references = pBatch.views.references[:0]
			}
			if k := pBatch.keyPlan; k != nil {
				if err := k.subscribe(&sc.session, len(rawReq)); err != nil {
					pBatch.stats.Incomplete = true
				}
			}
			if err := sc.startPath(); err != nil {
				pBatch.stats.mark(HTTPAmbiguousTarget)
			}
			used, err := sc.session.FeedIsolated(rawReq, true)
			if err != nil {
				pBatch.stats.Incomplete = true
			}
			sc.endPath()
			sc.session.deliverExtent(&pBatch.stats, used, len(rawReq), nil)
			proto.observeDelivery(sc.session.session.cursor.Extent(), sc.session.session.cursor.ControlBits(), sc.session.Remainder())
			proto.delivery.finish(sc.session.session.cursor.Extent(), &pBatch.stats)
			sc.session.session.consumer.observePtr = nil
			sc.session.session.consumer.attachments = nil
			sc.session.session.consumer.endpoint = nil
			sc.session.session.consumer.keys = nil
			sc.session.session.consumer.valueFacts = nil
			cov := sc.session.Coverage()
			pBatch.finishOccurrences(call)
			pBatch.stats.cookieContext(sc.session.Context().Cookies)
			pBatch.stats.Smuggling |= proto.smuggling
			pBatch.stats.TrustHeaders |= proto.trust
			if proto.framingConflict {
				pBatch.stats.mark(HTTPFramingConflict)
			}
			if !cov.Done || cov.Status&(ragel.Partial|ragel.Overflow|ragel.Truncated) != 0 {
				pBatch.stats.Incomplete = true
			}
		}
		*request = proto.request
		request.project(&httpBlock)
		if len(call.params) > 0 {
			target.Params = call.params
		} else {
			target.Params = []ParamSlot{}
		}
		if pBatch.views != nil {
			pBatch.views.build(target, &httpBlock, pBatch)
		}
		exchange.hints = pBatch.signals
		clear(pBatch.slots)
	}

	// ==================== 2. Single-Pass HTTP Response via FieldSession ====================
	if len(rawResp) > 0 {
		if err := sc.session.resetHTTPPtr(plans.FlowResponse, 0, sc.onResponse); err == nil {
			if _, err := sc.session.Feed(rawResp, true); err != nil {
				pBatch.stats.Incomplete = true
			}
			profile := sc.session.ResponseObservation()
			proto.commitResponse(&profile, &exchange.sketch)
			profile.count(&pBatch.stats)
			if profile.Incomplete {
				pBatch.stats.Incomplete = true
			}
			sc.session.session.consumer.observePtr = nil
		}
		*response = proto.response
	}

	exchange.missing = false
	exchange.present = true
	if v := sc.batch.views; v != nil && v.transaction != nil {
		*v.transaction = *exchange
	}
	*fd = *target
	exchange.complete(&httpBlock, &fd.Vec2x)
	fd.AggPayloadVec = fd.Vec2x.ToPVec()
	for i := range fd.Params {
		slot := &fd.Params[i]
		stampHTTPContext(&slot.Vec2x, encodeParamLocation(slot.Location), &httpBlock)
	}

	if borrow {
		sc.borrowed = call.params
	}
	*call = messageDelivery{}
}

// Return the peak of four non-negative activations. Comparisons with
// NaN never win and the initial value keeps zero positive.
func attack4(v *PVec2x, j int) float32 {
	var peak float32
	if v[j] > peak {
		peak = v[j]
	}
	if v[j+1] > peak {
		peak = v[j+1]
	}
	if v[j+2] > peak {
		peak = v[j+2]
	}
	if v[j+3] > peak {
		peak = v[j+3]
	}
	return peak
}

func maxParamSlotAttack(v *PVec2x) float32 {
	return max(attack4(v, 24), attack4(v, 28), attack4(v, 32), attack4(v, 36),
		attack4(v, 64), attack4(v, 68), attack4(v, 72), attack4(v, Dim2xSubOpenRedirect))
}

func splitHTTPHeadBody(raw []byte) (head, body []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[:idx], raw[idx+4:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, nil
}

func moveLastTo[T any](s []T, index int) {
	last := s[len(s)-1]
	copy(s[index+1:], s[index:len(s)-1])
	s[index] = last
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHexBytes(s []byte) bool {
	for i := 0; i < len(s); i++ {
		if unhex(s[i]) < 0 {
			return false
		}
	}
	return len(s) > 0
}

func isUUIDSegBytes(s []byte) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if unhex(s[i]) < 0 {
			return false
		}
	}
	return true
}

// Standalone record readers use the same compiled JSON string plan.
func readJSONStringBytes(b []byte, startQuote int) ([]byte, int) {
	return plans.JSONInterior(b, startQuote)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
