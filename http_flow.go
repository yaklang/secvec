package secvec

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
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
	overflow            []overflowField
	current             httpFieldMeta
	views               *httpParamViews
	formHint            bool
	jsonLDKnown, jsonLD bool
	wireIntegrity       httpWireIntegrityState
	formBindings        *ragel.FieldBindings
	slots               []httpParamRef
	rawSlices           [][]byte
	sliceStack          [32][]byte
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
	if b.rawSlices == nil {
		b.rawSlices = b.sliceStack[:0]
	}
	b.rawSlices = b.rawSlices[:0]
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
	work                                *HTTPWork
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
	b.rawSlices = append(b.rawSlices, embedRaw)
	if b.views != nil {
		b.views.coldDirty = true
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
	Method           string              `json:"method"`
	RawPath          string              `json:"raw_path"`
	EndpointTemplate string              `json:"endpoint_template"`
	Host             string              `json:"host,omitempty"`
	StatusCode       int                 `json:"status_code"`
	ContentType      string              `json:"content_type"`
	RespContentType  string              `json:"resp_content_type"`
	Business         HTTPBusinessContext `json:"business,omitempty"`
	Params           []ParamSlot         `json:"params"`
	AggPayloadVec    PVec                `json:"agg_payload_vec"`
	Vec2x            PVec2x              `json:"vec_2x"` // Unified 128d flow vector (Vec2x.ToPVec() == AggPayloadVec)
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

func (s *httpTokenSketch) addPrefixLowerBytes(prefix string, raw []byte) {
	if hasHighByteSlice(raw) {
		s.addPrefixStr(prefix, strings.ToLower(string(raw)))
		return
	}
	var h uint64 = 0xcbf29ce484222325
	for i := 0; i < len(prefix); i++ {
		h = (h ^ uint64(prefix[i])) * 0x100000001b3
	}
	for i := 0; i < len(raw); i++ {
		h = (h ^ uint64(asciiLowerLUT[raw[i]])) * 0x100000001b3
	}
	s.recordHash(h)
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
	session  FieldSession
	batch    httpParamBatch
	endpoint []byte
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

func dissectHTTP(rawReq, rawResp []byte, meta FlowMeta, reqStr string, fd *FlowDissection, sc *httpFlowScratch, params []ParamSlot, borrow bool) {
	sc.batch.stats = HTTPScanStats{InputBytes: len(rawReq) + len(rawResp)}
	var httpBlock [40]float32 // Maps directly onto PVec2x[88..127]
	var exchange httpFlowEvidence
	exchange.requestBytes = len(rawReq)
	exchange.hasResponse = len(rawResp) > 0
	exchange.meta = meta
	sketch := &exchange.sketch
	request, response := &exchange.request, &exchange.response

	sliceText := func(base []byte, baseStr string, start, end int) ([]byte, string) {
		if start < 0 {
			start = 0
		}
		if end > len(base) {
			end = len(base)
		}
		if end < start {
			end = start
		}
		raw := base[start:end]
		if borrow {
			return raw, unsafe.String(unsafe.SliceData(raw), len(raw))
		}
		return raw, reqSliceString(base, baseStr, raw)
	}

	var proto httpProtocolFacts

	// ==================== 1. Single-Pass HTTP Request via FieldSession ====================
	if len(rawReq) > 0 {
		pBatch := &sc.batch
		pBatch.init()
		params = params[:0]
		var (
			pendingHeader    string
			pendingHeaderPar int
			pendingKey       string
			pendingKeyPar    int
			pendingPart      string
		)
		emitReq := func(res *FieldResult) {
			f := res.liveFacts()
			raw, text := sliceText(rawReq, reqStr, f.RawStart, f.RawEnd)
			id := res.Identity
			v, ok := res.vectorPtr()
			obsName := pendingHeader
			if id.Part == plans.FlowQueryValue && id.Parent == pendingKeyPar {
				obsName = pendingKey
			}
			proto.observeRequest(res, v, ok, text, raw, obsName, false)
			switch id.Part {
			case plans.FlowMethod:
				if proto.method != "" {
					fd.Method = proto.method
				} else {
					fd.Method = text
				}
				sketch.addPrefixStr("M:", fd.Method)
				return
			case plans.FlowProtocol:
				return
			case plans.FlowHeaderName:
				pendingHeader, pendingHeaderPar = text, id.Parent
				sketch.addPrefixLowerBytes("H:", raw)
				return
			case plans.FlowPartName:
				pendingPart = text
				return
			case plans.FlowTarget:
				fd.RawPath = text
				sc.endpoint = append(sc.endpoint[:0], fd.Method...)
				sc.endpoint = append(sc.endpoint, ' ')
				sc.endpoint = append(sc.endpoint, raw...)
				if borrow {
					fd.EndpointTemplate = unsafe.String(unsafe.SliceData(sc.endpoint), len(sc.endpoint))
				} else {
					fd.EndpointTemplate = string(sc.endpoint)
				}
				sketch.addPrefixStr("P:", text)
			}

			var (
				loc       ParamLocation
				name      string
				container uint8
			)
			switch id.Part {
			case plans.FlowTarget:
				loc, name = LocPath, "_uri_path"
			case plans.FlowHeaderValue:
				switch id.Property.Role {
				case plans.HeaderHost:
					fd.Host = text
				case plans.HeaderContentType:
					fd.ContentType = text
				}
				if !shouldAdmitHeaderValue(id.Property, res.State, v) {
					return
				}
				loc = LocHeader
				if id.Parent == pendingHeaderPar {
					name = pendingHeader
				}
			case plans.FlowQueryName:
				pendingKey, pendingKeyPar = text, id.Parent
				proto.biz.observeKey(LocQuery, int32(id.Parent), text, -1)
				if !id.Bare {
					return
				}
				loc, name = LocQuery, text
			case plans.FlowQueryValue:
				loc = LocQuery
				if id.Parent == pendingKeyPar {
					name = pendingKey
				}
				proto.biz.observeValue(LocQuery, int32(id.Parent), name, raw)
			case plans.FlowCookieName:
				pendingKey, pendingKeyPar = text, id.Parent
				if !id.Bare {
					return
				}
				loc, name = LocCookie, text
			case plans.FlowCookieValue:
				loc = LocCookie
				if id.Parent == pendingKeyPar {
					name = pendingKey
				}
			case plans.FlowFormName:
				pendingKey, pendingKeyPar = text, id.Parent
				proto.biz.observeKey(LocBody, int32(id.Parent), text, -1)
				if !id.Bare {
					return
				}
				loc, name, container = LocBody, text, httpForm
			case plans.FlowFormValue:
				loc, container = LocBody, httpForm
				if id.Parent == pendingKeyPar {
					name = pendingKey
				}
				proto.biz.observeValue(LocBody, int32(id.Parent), name, raw)
			case plans.FlowJSONName:
				proto.biz.observeKey(LocBody, int32(id.Scope.ID), text, -1)
				sketch.addPrefixStr("J:", text)
				return
			case plans.FlowJSONString, plans.FlowJSONLiteral:
				loc, container = LocBody, httpJSON
				if res.KeyEnd > 0 && res.KeyStart >= 0 && res.KeyStart <= res.KeyEnd && res.KeyEnd <= f.RawStart {
					_, name = sliceText(rawReq, reqStr, res.KeyStart, res.KeyEnd)
				}
				proto.biz.observeValue(LocBody, int32(id.Scope.ID), name, raw)
			case plans.FlowPartHeader, plans.FlowPartData:
				if id.Part == plans.FlowPartData && isPureBinaryMediaPart(res, v) {
					return
				}
				loc, name, container = LocBody, pendingPart, httpMultipart
			case plans.FlowBody, plans.FlowOpaque:
				proto.biz.observeRawBody(raw)
				loc, name = LocBody, "_body"
			default:
				return
			}

			if !ok {
				if res.State == FieldPartial {
					v = (*PVec2x)(&res.Projection.Vector)
				} else if res.State != FieldEmpty {
					return
				}
			}
			exchange.pool.accept(v)
			params = append(params, ParamSlot{
				Location: loc,
				Name:     name,
				Value:    text,
				Vec2x:    *v,
				Vec:      v.ToPVec(),
			})
			if pBatch.views != nil {
				pBatch.views.coldDirty = true
				pBatch.views.fields = append(pBatch.views.fields, httpFieldMeta{
					rawWidth:  len(raw),
					container: container,
					parent:    uint64(id.Parent),
				})
			}
		}

		if err := sc.session.resetHTTPPtr(plans.FlowRequest, 0, emitReq); err == nil {
			_, _ = sc.session.Feed(rawReq, true)
			cov := sc.session.Coverage()
			pBatch.stats.InputFields = len(params)
			pBatch.stats.PayloadBytes = cov.Flow.FieldBytes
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
		if len(params) > 0 {
			fd.Params = params
		} else {
			fd.Params = []ParamSlot{}
		}
		if pBatch.views != nil {
			pBatch.views.build(fd, &httpBlock, pBatch)
		}
		exchange.hints = pBatch.signals
	}

	// ==================== 2. Single-Pass HTTP Response via FieldSession ====================
	if len(rawResp) > 0 {
		emitResp := func(res *FieldResult) {
			f := res.liveFacts()
			raw, text := sliceText(rawResp, "", f.RawStart, f.RawEnd)
			id := res.Identity
			v, ok := res.vectorPtr()
			proto.observeResponse(res, v, ok)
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
				sketch.addPrefixLowerBytes("RH:", raw)
			case plans.FlowHeaderValue:
				proto.biz.observeResponseHeader(id.Property.Role, raw)
				if id.Property.Role == plans.HeaderContentType {
					fd.RespContentType = text
				}
			case plans.FlowJSONName:
				proto.biz.observeResponseKey(raw)
			}
		}
		if err := sc.session.resetHTTPPtr(plans.FlowResponse, 0, emitResp); err == nil {
			_, _ = sc.session.Feed(rawResp, true)
		}
		*response = proto.response
	}

	exchange.missing = false
	exchange.present = true
	if v := sc.batch.views; v != nil && v.transaction != nil {
		*v.transaction = exchange
	}
	exchange.complete(&httpBlock, &fd.Vec2x)
	fd.AggPayloadVec = fd.Vec2x.ToPVec()
	fd.Business = proto.finalizeBusinessContext()
	for i := range fd.Params {
		slot := &fd.Params[i]
		stampHTTPContext(&slot.Vec2x, encodeParamLocation(slot.Location), &httpBlock)
	}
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
