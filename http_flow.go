package secvec

import (
	"bytes"
	"encoding/binary"
	"math"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Defer allocating the two large vectors per slot until field extraction
// and overflow selection establish the exact result size.
type httpParamRef struct {
	loc         ParamLocation
	name, value string
}

type httpParamBatch struct {
	keyPlan           *parameterKeys
	pool              assignmentPool
	committed         []projector.Field
	projectedSlots    []int // increasing dissection slot per committed field
	cookieProjections uint8
	multipartReader   *ragel.MultipartReader
	formBindings      *ragel.FieldBindings
	identifiers       []httpIdentifier
	jsonTypes         []int
	jsonCursor        jsonWireCursor
	jsonBatchBuf      ragel.JSONBatchBuf
	formProjection    ragel.FormProjection
	listProjection    ragel.ListProjection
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
	wire                requestScan
	wireIntegrity       httpWireIntegrityState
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
	b.pool.reset()
	b.committed = b.committed[:0]
	b.projectedSlots = b.projectedSlots[:0]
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

// The header loop reuses its lowercase buffer. Give each borrowed name a
// disjoint slice in the existing batch arena, with no unbounded interning.
func (b *httpParamBatch) headerName(low []byte) string {
	if b.regions != nil {
		dst := b.allocScratch(len(low))
		copy(dst, low)
		return b.fieldString(dst)
	}
	return string(low)
}

func (b *httpParamBatch) jsonKeyExpression(k string) string {
	switch k {
	case "__proto__":
		return `{"__proto__":{"polluted":1}}`
	case "constructor":
		return `{"constructor":{"polluted":1}}`
	case "prototype":
		return `{"prototype":{"polluted":1}}`
	}
	if b.regions != nil {
		dst := b.allocScratch(len(k) + 3)
		dst[0] = '"'
		copy(dst[1:], k)
		copy(dst[len(k)+1:], `":`)
		return b.fieldString(dst)
	}
	return `"` + k + `":`
}

// A contiguous body fold has a monotone source map. It is never
// available for compressed, chunked or otherwise transformed requests.
type httpFoldTrace struct {
	original []byte // contiguous entity before width normalization, borrowed during screening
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

// Only borrow the reserve when the whole body plus the previously
// admitted fields fit. An oversized part must not displace its siblings.
// The raw lane and its canonical track use the same upper bound.
func (b *httpParamBatch) admitBulkBody(n int, records bool) {
	r := b.regions
	if r == nil || records && !r.recordReserve || r.bulkBusy || r.bulkLimit <= r.maxBytes || n <= r.maxBytes-r.used ||
		n > r.bulkLimit-r.used || b.stats.Incomplete {
		return
	}
	if r.bulkSlots != nil {
		select {
		case r.bulkSlots <- struct{}{}:
			// releaseInput returns the slot after the payload scan.
			r.bulkHeld = true
		default:
			r.bulkBusy = true
			return
		}
	}
	r.maxBytes, r.bulkField = r.bulkLimit, r.bulkLimit
	if records {
		// Only grow the aggregate budget. Reject an oversized scalar
		// before it can displace later fields or consume decoder space.
		r.bulkField = r.decodeBytes
	}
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

var (
	originReqHeaderID = plans.RequestHeaderPlan().Identify([]byte("origin")).ID
	teReqHeaderID     = plans.RequestHeaderPlan().Identify([]byte("transfer-encoding")).ID
)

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
		meta.admitKey(name)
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
				// Select the token plan only for requests with a possible
				// named operation. A configured alias may supply the key.
				b.regions.arguments = true
			}
		}
	}
}

func (b *httpParamBatch) addString(loc ParamLocation, name, valStr, embedStr string) {
	var raw []byte
	if len(embedStr) > 0 {
		raw = unsafe.Slice(unsafe.StringData(embedStr), len(embedStr))
	}
	b.addBytes(loc, name, valStr, raw)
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
	Meta    FlowMeta
	result  FlowDissection
	params  []ParamSlot
	request []byte
	scratch httpFlowScratch
	views   httpParamViews
}

type httpFlowScratch struct {
	columns      ragel.PropertyColumns
	cookieNames  ragel.ListNames
	cookieValues ragel.ListValues
	cookieBatch  ragel.ListCursor
	seenHdrNames [48][]byte
	request      requestScan
	response     httpScanScratch
	operands     parameterColumns
	preScanDec   [1536]byte

	batch    httpParamBatch
	endpoint []byte
	vecs     []PVec2x

	uaCache     [32]protocolFlagCache256
	originCache [16]protocolFlagCache128
	bodyCache   [16]protocolFlagCache128
}

// Each lane owns its keys and flags. Neither scanner output nor request
// storage is stable across calls to the same workspace.
type protocolFlagCache struct {
	flags httpProtocolFlags
	hash  uint64
	n     uint16
	used  bool
}

type protocolFlagCache128 struct {
	protocolFlagCache
	buf [128]byte
}

type protocolFlagCache256 struct {
	protocolFlagCache
	buf [256]byte
}

func protocolFlagHash(b []byte) uint64 {
	const prime = 0x9e3779b185ebca87
	h := uint64(len(b)) * prime
	for len(b) >= 8 {
		h = (h ^ binary.LittleEndian.Uint64(b)) * prime
		h ^= h >> 33
		b = b[8:]
	}
	for _, c := range b {
		h = (h ^ uint64(c)) * prime
	}
	return h ^ h>>32
}

func (e *protocolFlagCache) hit(buf, b []byte, hash uint64) bool {
	return e.used && e.hash == hash && int(e.n) == len(b) && bytes.Equal(buf[:e.n], b)
}

// An eligible nonempty lane returns nil from projected only on a hit.
// Its logical coverage is identical to a scan, even for all-zero flags.
func (e *protocolFlagCache) result(buf, b []byte, hash uint64, scanned *httpProtocolFlags, stats *HTTPScanStats) *httpProtocolFlags {
	if scanned == nil {
		stats.ProtocolRegions++
		stats.ProtocolBytes += len(b)
		return &e.flags
	}
	e.flags, e.hash, e.n = *scanned, hash, uint16(len(b))
	copy(buf, b)
	e.used = true
	return scanned
}

func (sc *httpFlowScratch) projectRequest(path *httpPathProjection, ua, body, origin []byte, screen bool, stats *HTTPScanStats) (pathSc, uaSc, bodySc, originSc *httpProtocolFlags) {
	scanUA, scanBody, scanOrigin := ua, body, origin
	var uaEntry *protocolFlagCache256
	var bodyEntry *protocolFlagCache128
	var originEntry *protocolFlagCache128
	var uaHash, bodyHash, originHash uint64
	if len(ua) > 0 && len(ua) <= len(sc.uaCache[0].buf) {
		uaHash = protocolFlagHash(ua)
		uaEntry = &sc.uaCache[int(uaHash)&(len(sc.uaCache)-1)]
		if uaEntry.hit(uaEntry.buf[:], ua, uaHash) {
			scanUA = nil
		}
	}
	// The shortest marker consumed by the body projection is "query"
	// including its quotes. A short body still needs a non-nil result.
	shortBody := screen && len(body) > 0 && len(body) < 7
	if shortBody {
		scanBody = nil
	} else if len(body) > 0 && len(body) <= len(sc.bodyCache[0].buf) {
		bodyHash = protocolFlagHash(body)
		bodyEntry = &sc.bodyCache[int(bodyHash)&(len(sc.bodyCache)-1)]
		if bodyEntry.hit(bodyEntry.buf[:], body, bodyHash) {
			scanBody = nil
		}
	}
	if len(origin) > 0 && len(origin) <= len(sc.originCache[0].buf) {
		originHash = protocolFlagHash(origin)
		originEntry = &sc.originCache[int(originHash)&(len(sc.originCache)-1)]
		if originEntry.hit(originEntry.buf[:], origin, originHash) {
			scanOrigin = nil
		}
	}

	beforeCalls, beforeRegions := stats.ProtocolCalls, stats.ProtocolRegions
	pathSc, uaSc, bodySc, originSc = sc.request.projected(path, scanUA, scanBody, scanOrigin, stats)
	if uaEntry != nil {
		uaSc = uaEntry.result(uaEntry.buf[:], ua, uaHash, uaSc, stats)
	}
	if shortBody {
		bodySc = (*httpProtocolFlags)(&sc.request.flags[2])
		clear(bodySc[:])
		stats.ProtocolRegions++
		stats.ProtocolBytes += len(body)
	} else if bodyEntry != nil {
		bodySc = bodyEntry.result(bodyEntry.buf[:], body, bodyHash, bodySc, stats)
	}
	if originEntry != nil {
		originSc = originEntry.result(originEntry.buf[:], origin, originHash, originSc, stats)
	}
	if stats.ProtocolCalls == beforeCalls && stats.ProtocolRegions != beforeRegions {
		stats.ProtocolCalls++
	}
	return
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
	var sketch httpTokenSketch
	// The legacy projection hashes wire tokens into its final block.
	// Region models consume the protocol coordinates and construct their
	// own field sketches. No wire sketch is read on that path.
	wireSketch := sc.batch.regions == nil

	if len(rawReq) > 0 || len(rawResp) > 0 {
		httpBlock[Dim2xHasHTTPCtx-88] = 1.0
	}

	var dynamicRequestPath bool

	// ==================== 1. Parse HTTP Request ====================
	if len(rawReq) > 0 {
		var body []byte

		var start plans.StartLine
		var requestHead plans.Head
		var pathPrefix ragel.PathBatch
		reqLine, remLines := requestHead.SplitStartPath(plans.RequestHead(), rawReq, &start, plans.RequestPath(), &pathPrefix)
		m, target, rawPath, rawQuery, authority := start.RequestFields(reqLine)
		ambiguous := start.Ambiguous
		if ambiguous && sc.batch.regions != nil && sc.batch.regions.screen {
			sc.batch.stats.mark(HTTPAmbiguousTarget)
		}
		fd.Method = m
		httpBlock[Dim2xHTTPMethodRisk-88] = encodeMethodRisk(m)
		if wireSketch {
			sketch.addPrefixStr("M:", m)
		}

		fd.RawPath = reqSliceString(rawReq, reqStr, rawPath)

		pBatch := &sc.batch
		pBatch.init()
		unfoldHdrs := pBatch.regions != nil && pBatch.regions.screen && pBatch.regions.framing.UnfoldHeaders
		pBatch.wireIntegrity.beginRequest(m, authority, rawPath, start.HasUserinfo)
		untrustedEdge := false
		var screen *httpParamBatch
		decodeBytes := maxDeobfuscatedHTTPBodyBytes
		if pBatch.regions != nil && pBatch.regions.screen {
			screen = pBatch
			decodeBytes = pBatch.regions.decodeBytes
			untrustedEdge = pBatch.regions.framing.UntrustedClientIPHeaders
			if r := pBatch.regions; r.checkEnvelope {
				r.unsupportedLine = !start.Supported(r.framing.WireMessage)
			}
		}
		sc.endpoint = append(sc.endpoint[:0], m...)
		sc.endpoint = append(sc.endpoint, ' ')
		endpoint, depth, dynCount := normalizePathPrefix(rawPath, rawReq, reqStr, sc.endpoint, pBatch, &pathPrefix)
		pathSlots := len(pBatch.slots)
		pathProjection := &pBatch.wireIntegrity.path
		dynamicRequestPath = pathProjection.facts.Last&(1<<vecplan.PathDynamic) != 0
		// Preserve the empty-slice representation for a header-only request.
		hasFields := pathSlots > 0 || len(rawQuery) > 0 || len(remLines) > 2
		sc.endpoint = endpoint
		if borrow {
			fd.EndpointTemplate = unsafe.String(unsafe.SliceData(endpoint), len(endpoint))
		} else {
			fd.EndpointTemplate = string(endpoint)
		}
		if wireSketch {
			sketch.addPrefixStr("P:", fd.EndpointTemplate[len(m)+1:])
		}

		if depth > 0 {
			httpBlock[Dim2xHTTPPathDepth-88] = clamp01(float64(depth) / 8.0)
			httpBlock[Dim2xHTTPPathDynRatio-88] = clamp01(float64(dynCount) / float64(depth))
		}

		if len(rawQuery) > 0 {
			qStart := len(pBatch.slots)
			var record assignmentRecord
			_ = extractPairs(rawQuery, rawReq, reqStr, LocQuery, pBatch, 48, false, &record)
			if screen != nil {
				pBatch.emitHPPJoinedViews(LocQuery, qStart)
				if record.needsQueryProof(rawQuery, len(pBatch.slots)-qStart >= 2) {
					pBatch.wireIntegrity.observeProjectedParameters(rawQuery, qStart, LocQuery, &record)
				}
			}
		}

		// Request Headers
		hdrCount := 0
		hdrParamCount := 0

		hasAcceptLang, hasSecFetch := false, false
		var fetchMode, pingTarget []byte
		var originSeen, markerConflict bool
		var chunkedTE bool
		var reqContentEncoding, rawCT, rawTE []byte
		var requestMedia, rawCTFlags httpMedia // follows the retained raw occurrence, even across duplicates
		wafBypassHdr := 0.0
		var uaBytes []byte
		isUpload := 0.0

		// Defer one candidate Origin to the same Ragel batch as URI, UA
		// and body. Resolve it early only on duplicates or at the quota edge.
		hr := getRulesEngine().http()
		var origin, originHost []byte
		var originRef uint32
		cols := &sc.columns
		if pBatch.regions != nil && pBatch.views != nil {
			cols.Reset(requestColumns)
		} else {
			cols.Reset(requestMediaColumns)
		}
		if err := requestHead.UseColumns(cols); err != nil {
			panic(err)
		}
		var referer []byte
		var repeatedReferer bool
		originIndex := 0
		var curReqHeaderID uint16
		finishOrigin := func(state *httpProtocolFlags) {
			if state == nil {
				_, _, _, state = sc.projectRequest(&httpPathProjection{}, nil, nil, originHost, false, &pBatch.stats)
			}
			if state.HasFlag(hr.httpWireFlags.hostSSRFOrOAST) {
				if pBatch.regions != nil || hdrParamCount < 48 {
					saved, savedID := pBatch.current.headerRef, pBatch.current.reqHeaderID
					pBatch.current.headerRef, pBatch.current.reqHeaderID = originRef, originReqHeaderID
					pBatch.insertWholeValue(originIndex, LocHeader, "origin", reqSliceString(rawReq, reqStr, origin), origin)
					pBatch.current.headerRef, pBatch.current.reqHeaderID = saved, savedID
					hdrParamCount++
				} else if pBatch.reserveOverflow(LocHeader, len("origin")+len(origin), origin) {
					pBatch.addWholeOverflow(LocHeader, "origin", reqSliceString(rawReq, reqStr, origin), origin)
				}
			}
			origin, originHost, originRef = nil, nil, 0
		}
		addHeaderParam := func(name string, valBytes []byte) {
			if originHost != nil && hdrParamCount >= 47 {
				finishOrigin(nil)
			}
			if pBatch.regions != nil || hdrParamCount < 48 {
				savedID := pBatch.current.reqHeaderID
				pBatch.current.reqHeaderID = curReqHeaderID
				pBatch.addWholeValue(LocHeader, name, reqSliceString(rawReq, reqStr, valBytes), valBytes)
				pBatch.current.reqHeaderID = savedID
				hdrParamCount++
			} else if pBatch.reserveOverflow(LocHeader, len(name)+len(valBytes), valBytes) {
				pBatch.addWholeOverflow(LocHeader, name, reqSliceString(rawReq, reqStr, valBytes), valBytes)
			}
		}

		// Retain just the completed role on its originating field. The
		// scanner can admit short values without a syntax callback.
		addTypedHeader := func(name string, value []byte, admit bool, protocolID uint16) {
			proof := screen != nil && headerOperation(name, value)
			if admit || proof {
				pBatch.current.terminalCommand = proof
				pBatch.current.protocolID = protocolID
				addHeaderParam(name, value)
				pBatch.current.protocolID = 0
				pBatch.current.terminalCommand = false
			}
		}

		seenHdrNames := &sc.seenHdrNames
		cookies := &sc.cookieBatch
		cookies.Reset(pBatch.cookieGrammar())
		if screen != nil {
			sc.cookieNames.Values = &sc.cookieValues
		}
		var kLowStack [48]byte
		var field ragel.PropertyLine
		var control plans.Control
		var prevHdrRaw []byte
		var (
			authHdrCount, proxyAuthHdrCount, fwdAuthHdrCount, cookieHdrCount int
			routeOverrideCount                                               int
			acceptHdrs                                                       [4][]byte
			nAcceptHdrs                                                      int
			nSeenHdrNames                                                    int
			upgradeVal, connVal                                              []byte
			wsKeyVal, wsVerVal, h2SettingsVal                                []byte
			hasWSKeyHdr, hasWSVerHdr, hasH2SettingsHdr                       bool
		)
		if screen != nil {
			tReq := trimScalar(reqLine)
			if (bytes.HasPrefix(tReq, []byte("PRI ")) && !bytes.Equal(tReq, []byte("PRI * HTTP/2.0"))) ||
				(sliceHasSuffixASCII(tReq, " http/0.9") && containsFoldSlice(remLines[:min(len(remLines), 512)], "host:")) {
				prev := len(pBatch.slots)
				pBatch.addWholeValue(LocPath, "_protocol", reqSliceString(rawReq, reqStr, reqLine), reqLine)
				if len(pBatch.slots) > prev {
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocPath)
				}
			} else if start.TargetHit {
				prev := len(pBatch.slots)
				pBatch.addWholeValue(LocPath, "_protocol", reqSliceString(rawReq, reqStr, target), target)
				if len(pBatch.slots) > prev {
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocPath)
				}
			} else if wk := inspectOuterRequestLineAndPath(&start, rawPath, pathProjection.facts.Seen); wk != wireAlertNone {
				pBatch.wireIntegrity.recordAlert(wk, -1, LocPath)
			}
		}
		for len(remLines) > 0 {
			curReqHeaderID = 0
			block := remLines
			var ln, kLow []byte
			ln, remLines, kLow = requestHead.OpenHeader(remLines, kLowStack[:], wireSketch, &field, &control, cookies)
			var orphanHdrInject bool
			streamingCookie := cookies.Active()
			if streamingCookie {
				_, orphanHdrInject = consumeCookiePairs(block[field.Delimiter+1:], rawReq, reqStr, pBatch, 24, &sc.cookieNames, cookies)
				ln, remLines = requestHead.CloseCookie(block, &field, cookies)
			}
			if len(ln) == 0 {
				if len(block)-len(remLines) > 2 && requestHead.MixedContinuation(remLines) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleBareLF
				}
				body = remLines
				break
			}
			if screen != nil && ln[0] == ':' && isHTTP2PseudoHeaderOnHTTP1(ln) {
				pBatch.stats.mark(HTTPMalformedHeader)
				prev := len(pBatch.slots)
				addHeaderParam("_raw", ln)
				if len(pBatch.slots) > prev {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocHeader)
				}
				continue
			}
			colon, validName, kBytes := field.Delimiter, field.Valid, field.Raw(ln)
			if screen != nil && field.HasNUL {
				pBatch.stats.mark(HTTPMalformedHeader)
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
			}
			if colon <= 0 {
				pBatch.stats.mark(HTTPMalformedHeader)
				if pBatch.regions != nil && pBatch.regions.screen {
					prev := len(pBatch.slots)
					addHeaderParam("_raw", ln)
					slot := -1
					if len(pBatch.slots) > prev {
						slot = len(pBatch.slots) - 1
					}
					prevName := prevHdrRaw[:min(len(prevHdrRaw), len(kLowStack))]
					if ((ln[0] == ' ' || ln[0] == '\t') && criticalObsFoldLine(prevName, ln)) ||
						ln[0] == ':' || (ln[0] == ';' && eqFoldASCII(prevName, "cookie")) ||
						looksLikeForgedLogEntry(ln) {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, slot, LocHeader)
					}
				}
				continue
			}
			prevHdrRaw = kBytes
			if validName {
				curReqHeaderID = field.ID
			}
			hdrCount++
			if screen != nil && nSeenHdrNames < len(seenHdrNames) {
				seenHdrNames[nSeenHdrNames] = kBytes
				nSeenHdrNames++
			}
			if screen != nil && !validName {
				pBatch.stats.mark(HTTPMalformedHeader)
				if (field.Role == plans.HeaderContentType || field.Role == plans.HeaderAuth || field.Role == plans.HeaderCookie) && len(kBytes) != colon {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
				} else if bytes.EqualFold(trimASCIISpaceBytes(kBytes), []byte("x(fwd)for")) &&
					(containsMIMEFoldASCII(ln[colon+1:], "127.0.0.1") || containsMIMEFoldASCII(ln[colon+1:], "localhost")) {
					pBatch.wireIntegrity.trust |= HTTPTrustSyntaxInjection
					pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
				} else if ((ln[0] == ' ' || ln[0] == '\t') && criticalObsFoldLine(kLow, ln)) || looksLikeForgedLogEntry(ln) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
				}
			}
			vBytes := field.Value(ln)
			if wireSketch {
				sketch.recordHash(field.Hash)
			}

			if validName && field.Role == plans.HeaderParameter && (!unfoldHdrs || !startsContinuation(remLines)) {
				if len(vBytes) > 0 && field.ValueTags&plans.MarkParameter != 0 {
					addTypedHeader(plans.RequestHeaderPlan().Name(field.ID), vBytes, true, control.ExactID)
				}
				continue
			}
			switch field.Role {
			case plans.HeaderHost:
				badHostName := len(kBytes) != colon
				if screen != nil && (fd.Host != "" || len(vBytes) == 0) {
					pBatch.stats.mark(HTTPFramingConflict)
					if fd.Host != "" && len(vBytes) == 0 {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
					}
				}
				hostPoisoned := pBatch.wireIntegrity.inspectHostHeader(vBytes, badHostName)
				fd.Host = reqSliceString(rawReq, reqStr, vBytes)
				if hostPoisoned {
					if wafBypassHdr < 0.94 {
						wafBypassHdr = 0.94
					}
				}
				if field.ValueTags&plans.MarkHost != 0 || (hostPoisoned && len(vBytes) > 0 && (screen == nil || (len(vBytes) <= decodeBytes && !screen.skipRegion(LocHeader, len(vBytes))))) {
					prev := len(pBatch.slots)
					addHeaderParam("host", vBytes)
					if hostPoisoned && len(pBatch.slots) > prev {
						pBatch.wireIntegrity.hostSlot = len(pBatch.slots) - 1
						pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, pBatch.wireIntegrity.hostSlot, LocHeader)
					}
				}
			case plans.HeaderContentType:
				content, rawMedia, hasDelimiter := screen.consumeMedia(vBytes, &control)
				prevMultipart := rawCTFlags.has(plans.CTMultipart)
				curMultipart := rawMedia.has(plans.CTMultipart)
				if screen != nil && (fd.ContentType != "" || len(vBytes) == 0) {
					pBatch.stats.mark(HTTPFramingConflict)
					if rawCT != nil && len(vBytes) > 0 && !httpEqualFold(rawCT, string(vBytes)) {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
					}
				}
				if !prevMultipart || curMultipart {
					rawCT, rawCTFlags = vBytes, rawMedia
				}
				// The boundary is opaque. Avoid lowercasing its value or
				// treating its text as a charset or RPC media subtype.
				// Also recognize comma-prefixed or duplicate Content-Type parser differentials
				// (e.g., "application/x-www-form-urlencoded, multipart/form-data; boundary=...").
				if screen != nil && (rawMedia.has(plans.CTMultipartExact|plans.CTMultipartParam) || prevMultipart && !curMultipart) {
					fd.ContentType, requestMedia = "multipart/form-data", normalizedMultipart
				} else {
					fd.ContentType, requestMedia = content, rawMedia
				}
				if curMultipart || prevMultipart || rawMedia.has(plans.CTOctets) {
					isUpload = 0.95
				}
				if screen != nil {
					screen.regions.declaredCT = fd.ContentType
					screen.regions.rpc = requestMedia.rpc()
				}
				if requestMedia.isRPC(screen != nil) && httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.95 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.95
				}
				addTypedHeader("content-type", vBytes, hasDelimiter, control.ExactID)
			case plans.HeaderRPC, plans.HeaderConnect:
				if screen != nil {
					if field.Role == plans.HeaderRPC {
						screen.regions.grpcCoding.set(vBytes)
					} else {
						screen.regions.connectCoding.set(vBytes)
					}
				}
				if len(vBytes) > 0 && plans.HeaderParameterCandidate(&field, cols) {
					addHeaderParam(plans.RequestHeaderPlan().Name(field.ID), vBytes)
				}
			case plans.HeaderContentEncoding:
				if screen != nil && (reqContentEncoding != nil || len(vBytes) == 0) {
					pBatch.stats.mark(HTTPContentCoding)
				}
				reqContentEncoding = vBytes
				if field.ValueTags&plans.MarkValue != 0 {
					addHeaderParam("content-encoding", vBytes)
				}
			case plans.HeaderSignature:
				if httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.90 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.90
				}
				if pBatch.regions != nil && pBatch.regions.screen && field.ValueTags&plans.MarkStatement != 0 {
					addHeaderParam(plans.RequestHeaderPlan().Name(field.ID), vBytes)
				}
			case plans.HeaderUserAgent:
				markerConflict = markerConflict || uaBytes != nil
				uaBytes = vBytes
				addHeaderParam("user-agent", vBytes)
			case plans.HeaderAcceptLanguage:
				hasAcceptLang = true
				addTypedHeader("accept-language", vBytes, field.ValueTags&plans.MarkValue != 0, control.ExactID)
			case plans.HeaderFetchMode:
				hasSecFetch = true
				markerConflict = markerConflict || fetchMode != nil
				fetchMode = vBytes
				if field.ValueTags&plans.MarkQuoted != 0 {
					addHeaderParam("sec-fetch-mode", vBytes)
				}
			case plans.HeaderBrowser:
				hasSecFetch = true
				if field.ValueTags&plans.MarkQuoted != 0 {
					addHeaderParam("sec-ch-ua", vBytes)
				}
			case plans.HeaderAuth, plans.HeaderAPIKey, plans.HeaderToken:
				if field.Role == plans.HeaderAuth {
					authHdrCount++
				}
				httpBlock[Dim2xHTTPHasAuth-88] = 1.0
				authVal := vBytes
				if len(authVal) > 7 && httpHasPrefixFold(authVal, "bearer ") {
					authVal = trimASCIISpaceBytes(authVal[7:])
				} else if len(authVal) > 6 && httpHasPrefixFold(authVal, "basic ") {
					authVal = trimASCIISpaceBytes(authVal[6:])
				}
				prev := len(pBatch.slots)
				if len(authVal) > 0 {
					addTypedHeader(plans.RequestHeaderPlan().Name(field.ID), authVal, true, 0)
				}
				if screen != nil && (authHdrCount > 1 || (field.Role == plans.HeaderAPIKey && httpEqualFold(vBytes, "null"))) {
					slot := -1
					if len(pBatch.slots) > prev {
						slot = len(pBatch.slots) - 1
					}
					pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
					pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, slot, LocHeader)
				}
			case plans.HeaderCookie:
				cookieHdrCount++
				if httpBlock[Dim2xHTTPHasAuth-88] < 0.8 {
					httpBlock[Dim2xHTTPHasAuth-88] = 0.8
				}
				if !streamingCookie {
					_, orphanHdrInject = projectCookiePairs(vBytes, rawReq, reqStr, pBatch, 24, &sc.cookieNames)
				}
				if screen != nil && orphanHdrInject {
					pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
					pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocCookie)
				}
			case plans.HeaderContentLength:
				if screen != nil && len(vBytes) == 0 {
					pBatch.stats.mark(HTTPBodyLengthMismatch)
				}
				badCLName := len(kBytes) != colon
				leadingZeroOrOverflowCL := control.LeadingZero || len(vBytes) >= 16
				if badCLName || leadingZeroOrOverflowCL {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
					if wafBypassHdr < 0.95 {
						wafBypassHdr = 0.95
					}
				}
				clCount, declaredSize := requestHead.Lengths, requestHead.Declared
				clAdded := control.InvalidLength
				if clAdded {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
					if wafBypassHdr < 0.92 {
						wafBypassHdr = 0.92
					}
					prev := len(pBatch.slots)
					addHeaderParam("content-length", vBytes)
					if len(pBatch.slots) > prev {
						pBatch.wireIntegrity.clSlot = len(pBatch.slots) - 1
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, pBatch.wireIntegrity.clSlot, LocHeader)
					}
				}
				if declaredSize >= 0 {
					if pBatch.wireIntegrity.hasValidCL && pBatch.wireIntegrity.firstCLVal != declaredSize {
						pBatch.wireIntegrity.clDifferent = true
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
					} else if clCount > 1 {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
					}
					if !pBatch.wireIntegrity.hasValidCL {
						pBatch.wireIntegrity.hasValidCL = true
						pBatch.wireIntegrity.firstCLVal = declaredSize
					}
				}
				if (pBatch.wireIntegrity.clDifferent || badCLName || (screen != nil && (clCount > 1 || leadingZeroOrOverflowCL))) && !clAdded && len(vBytes) > 0 &&
					(screen == nil || (len(vBytes) <= decodeBytes && !screen.skipRegion(LocHeader, len(vBytes)))) {
					prev := len(pBatch.slots)
					addHeaderParam("content-length", vBytes)
					if len(pBatch.slots) > prev {
						pBatch.wireIntegrity.clSlot = len(pBatch.slots) - 1
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, pBatch.wireIntegrity.clSlot, LocHeader)
					}
				}
			case plans.HeaderTransferEncoding:
				badTEName := len(kBytes) != colon
				badTERawWS := control.ControlByte || control.DoubleSpace || control.TrailingSpace || bytes.HasSuffix(trimScalar(reqLine), []byte(" HTTP/1.0"))
				dupTE := requestHead.Transfers > 1
				nonCanonicalTE := dupTE || !control.Chunked || badTEName || badTERawWS
				if screen != nil && (dupTE || !control.Chunked) {
					pBatch.stats.mark(HTTPTransferCoding)
					if len(vBytes) > 0 && !control.Chunked {
						pBatch.stats.mark(HTTPUnsupportedCoding)
					}
				}
				rawTE = vBytes
				teHasChunked := control.ContainsChunked
				// Flag obfuscated TE.TE smuggling when Transfer-Encoding has OWS before colon,
				// stacked/quoted/obfuscated chunked token (e.g., "gzip, chunked", "xchunked", "\"chunked\""),
				// non-canonical padding, HTTP/1.0 TE, or multiple Transfer-Encoding headers.
				teObfuscated := badTEName || badTERawWS || dupTE || (nonCanonicalTE && (teHasChunked || field.ValueTags&plans.MarkValue != 0))
				if teObfuscated {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					if wafBypassHdr < 0.96 {
						wafBypassHdr = 0.96
					}
				}
				if field.ValueTags&plans.MarkValue != 0 || (teObfuscated && len(vBytes) > 0 && (screen == nil || (len(vBytes) <= decodeBytes && !screen.skipRegion(LocHeader, len(vBytes))))) {
					prev := len(pBatch.slots)
					addHeaderParam("transfer-encoding", vBytes)
					if len(pBatch.slots) > prev {
						pBatch.wireIntegrity.teSlot = len(pBatch.slots) - 1
						if teObfuscated {
							pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, pBatch.wireIntegrity.teSlot, LocHeader)
						}
					}
				} else if teObfuscated && screen != nil {
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
				}
			case plans.HeaderReferer:
				repeatedReferer = repeatedReferer || referer != nil
				referer = vBytes
				pBatch.current.headerRef = pBatch.retainHeader(cols, field.Role, len(vBytes))
				addHeaderParam("referer", vBytes)
				pBatch.current.headerRef = 0
			case plans.HeaderOrigin:
				markerConflict = markerConflict || originSeen
				originSeen = true
				if originHost != nil {
					finishOrigin(nil)
				}
				host, ok := browserOriginHost(vBytes)
				if !ok {
					pBatch.current.headerRef = pBatch.retainHeader(cols, field.Role, len(vBytes))
					addHeaderParam("origin", vBytes)
					pBatch.current.headerRef = 0
				} else if host != nil {
					origin, originHost, originIndex = vBytes, host, len(pBatch.slots)
					originRef = pBatch.retainHeader(cols, field.Role, len(vBytes))
				}
			default:
				if screen != nil {
					switch field.Role {
					case plans.HeaderProxyAuth:
						proxyAuthHdrCount++
					case plans.HeaderForwardedAuth:
						fwdAuthHdrCount++
					case plans.HeaderAccept:
						if nAcceptHdrs < len(acceptHdrs) {
							acceptHdrs[nAcceptHdrs] = vBytes
							nAcceptHdrs++
						}
					case plans.HeaderTE:
						chunkedTE = control.Lo != 0
					case plans.HeaderTrailer:
						trRem := vBytes
						for len(trRem) > 0 {
							tk, trTail, trMore := takeOperand(trRem, ',')
							tk = trimASCIISpaceBytes(tk)
							if len(tk) > 0 {
								if plans.ForbiddenTrailerName(tk) {
									pBatch.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
									pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
								}
								if pBatch.wireIntegrity.nDeclaredTr < len(pBatch.wireIntegrity.declaredTr) {
									pBatch.wireIntegrity.declaredTr[pBatch.wireIntegrity.nDeclaredTr] = tk
									pBatch.wireIntegrity.nDeclaredTr++
								}
							}
							if !trMore {
								break
							}
							trRem = trTail
						}
					case plans.HeaderConnection:
						connVal = vBytes
						if !httpEqualFold(vBytes, "keep-alive") && !httpEqualFold(vBytes, "close") &&
							(containsMIMEFoldASCII(vBytes, "x-admin") || containsMIMEFoldASCII(vBytes, "x-auth") || containsMIMEFoldASCII(vBytes, "x-forwarded")) {
							pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case plans.HeaderUpgrade:
						upgradeVal = vBytes
					case plans.HeaderWebSocketKey:
						wsKeyVal, hasWSKeyHdr = vBytes, true
					case plans.HeaderWebSocketVersion:
						wsVerVal, hasWSVerHdr = vBytes, true
					case plans.HeaderHTTP2Settings:
						h2SettingsVal, hasH2SettingsHdr = vBytes, true
					case plans.HeaderRoute:
						routeOverrideCount++
					case plans.HeaderFramingAlias:
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
					case plans.HeaderAdmin:
						if isBoolTrueVal(vBytes) {
							pBatch.wireIntegrity.trust |= HTTPTrustRouteOverride
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case plans.HeaderPrincipal:
						if isHighRoleVal(vBytes) {
							pBatch.wireIntegrity.trust |= HTTPTrustRouteOverride
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case plans.HeaderFrom:
						if httpHasPrefixFold(vBytes, "admin@") {
							pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
							pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
						}
					case plans.HeaderForwardedPrefix:
						if bytes.Contains(vBytes, []byte("..")) || httpHasPrefixFold(vBytes, "/admin") || httpHasPrefixFold(vBytes, "/internal") {
							pBatch.wireIntegrity.trust |= HTTPTrustRouteOverride
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case plans.HeaderRequestedWith:
						if bytes.IndexByte(vBytes, ';') >= 0 {
							pBatch.wireIntegrity.trust |= HTTPTrustSyntaxInjection
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case plans.HeaderIPAlias:
						if containsMIMEFoldASCII(vBytes, "127.0.0.1") || containsMIMEFoldASCII(vBytes, "localhost") {
							pBatch.wireIntegrity.trust |= HTTPTrustLoopbackSpoof
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					}
				}
				if tKind := plans.TrustHeaderKind(field.Class & plans.HeaderTrustKindMask); tKind != plans.TrustHeaderNone {
					if screen != nil && screen.regions.publishedBytes != 0 && tKind == plans.TrustHeaderMethodOverride {
						screen.regions.publishedBytes = 0
					}
					hName := plans.RequestHeaderPlan().Name(field.ID)
					candSlot := len(pBatch.slots)
					sScore := pBatch.wireIntegrity.inspectTrustHeader(tKind, hName, vBytes, candSlot, untrustedEdge)
					if sScore > wafBypassHdr {
						wafBypassHdr = sScore
					}
					poisonedThis := pBatch.wireIntegrity.alertSlot == candSlot
					legacyNeedsScan := field.Class&plans.HeaderLegacyScan != 0 &&
						(tKind != plans.TrustHeaderIPChain && tKind != plans.TrustHeaderSingleIP || field.ValueTags&plans.MarkValue != 0)
					if poisonedThis || sScore > 0 || legacyNeedsScan || field.ValueTags&plans.MarkValue != 0 {
						addHeaderParam(hName, vBytes)
						if poisonedThis && len(pBatch.slots) == candSlot {
							pBatch.wireIntegrity.alertSlot = -1
						}
					}
					continue
				}
				if screen != nil && field.Role == plans.HeaderResponseOnly && len(vBytes) > 0 {
					prev := len(pBatch.slots)
					addHeaderParam(plans.RequestHeaderPlan().Name(field.ID), vBytes)
					if len(pBatch.slots) > prev {
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocHeader)
					}
					continue
				}
				if screen != nil && screen.regions.framing.UnfoldHeaders && startsContinuation(remLines) {
					// Only the continuation grammar needs the physical lower-case spelling.
					if field.Valid && field.ID != 0 {
						kLow = kLowStack[:copy(kLowStack[:], plans.RequestHeaderPlan().Name(field.ID))]
					}
					var foldLine []byte
					foldLine, _ = nextHTTPLine(remLines)
					if len(foldLine) > 0 && (foldLine[0] == ' ' || foldLine[0] == '\t') && criticalObsFoldLine(kLow, foldLine) {
						prev := len(pBatch.slots)
						addHeaderParam(pBatch.projectedHeaderName(field.ID, kLow), foldLine)
						if len(pBatch.slots) > prev {
							pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
							pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocHeader)
						}
					}
					if rest, ok := screen.unfoldHeader(kLow, block, ln, remLines, colon); ok {
						remLines = rest
						continue
					}
					pBatch.stats.mark(HTTPMalformedHeader)
				}
				if screen != nil && field.Role == plans.HeaderPing {
					markerConflict = markerConflict || pingTarget != nil
					pingTarget = vBytes
				}
				if len(vBytes) > 0 && plans.HeaderParameterCandidate(&field, cols) {
					addTypedHeader(pBatch.projectedHeaderName(field.ID, kLow), vBytes, true, control.ExactID)
				}
			}
		}
		// Splitting a list across physical rows is observable independently
		// of a verified conflict. The row selector already classified the
		// version. No request-line search or value replay is needed here.
		if screen != nil && cookieHdrCount > 1 && start.RecordVersion != "HTTP/2" {
			if sc.cookieValues.Changed() || pBatch.stats.CookieAnomalies != 0 || pBatch.stats.CookieNamesIncomplete {
				pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
				pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocCookie)
			}
		}
		sc.cookieNames.Reset()
		curReqHeaderID = 0
		if requestHead.CRLF && requestHead.BareLF {
			pBatch.wireIntegrity.smuggling |= HTTPSmuggleBareLF
		}
		clCount, declaredSize := requestHead.Lengths, requestHead.Declared
		hasCL, hasTE := clCount > 0, requestHead.Transfers > 0
		isChunkedReq := requestHead.ContainsChunked
		multipart := screen != nil && requestMedia.has(plans.CTMultipart)
		if screen != nil && body == nil {
			pBatch.stats.mark(HTTPMalformedHeader)
		}
		if screen != nil && fd.Method == "GET" && hasTE && isChunkedReq && !hasCL && len(body) == 0 {
			slot := pBatch.wireIntegrity.teSlot
			if slot < 0 && len(rawTE) > 0 {
				prev := len(pBatch.slots)
				curReqHeaderID = teReqHeaderID
				addHeaderParam("transfer-encoding", rawTE)
				curReqHeaderID = 0
				if len(pBatch.slots) > prev {
					slot = len(pBatch.slots) - 1
					pBatch.wireIntegrity.teSlot = slot
				}
			}
			if slot >= 0 {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, slot, LocHeader)
			}
		}
		if screen != nil {
			if proxyAuthHdrCount > 1 || (authHdrCount > 0 && (proxyAuthHdrCount > 0 || fwdAuthHdrCount > 0)) || routeOverrideCount >= 2 {
				pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
				pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
			}
			if nAcceptHdrs >= 2 && isContradictoryAcceptPair(acceptHdrs[:nAcceptHdrs]) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
			}
			if hasTE && len(rawTE) == 0 && httpHasPrefixFold(trimASCIISpaceBytes(body), "chunked") {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
			}
			if hasCL && chunkedTE {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLTEDesync
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
			}
			for ti := 0; ti < pBatch.wireIntegrity.nDeclaredTr; ti++ {
				tk := pBatch.wireIntegrity.declaredTr[ti]
				for si := 0; si < nSeenHdrNames; si++ {
					if bytes.EqualFold(tk, seenHdrNames[si]) {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
						break
					}
				}
			}
			clear(seenHdrNames[:nSeenHdrNames])
			if len(upgradeVal) > 0 {
				badUpgrade := bytes.IndexByte(upgradeVal, ',') >= 0
				switch {
				case badUpgrade:
				case httpEqualFold(upgradeVal, "websocket"):
					badUpgrade = fd.Method != "GET" || !hasWSVerHdr || string(wsVerVal) != "13" ||
						!hasWSKeyHdr || len(wsKeyVal) != 24 || len(trimASCIISpaceBytes(body)) > 0
				case httpEqualFold(upgradeVal, "h2c"):
					var dbuf [256]byte
					dec, ok := decodeB64URLStrict(h2SettingsVal, dbuf[:])
					badUpgrade = fd.Method != "GET" || !hasH2SettingsHdr || !ok || len(dec) == 0 || len(dec)%6 != 0 ||
						!containsMIMEFoldASCII(connVal, "http2-settings") || len(trimASCIISpaceBytes(body)) > 0
				case httpHasPrefixFold(upgradeVal, "tls/"), httpHasPrefixFold(upgradeVal, "http/2"):
					badUpgrade = true
				}
				if badUpgrade {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
				}
			}
			if fd.Method == "POST" && bytes.HasPrefix(rawPath, []byte("/api/")) && len(trimASCIISpaceBytes(body)) == 0 &&
				len(rawQuery) > 0 && bytes.IndexByte(rawQuery, '[') < 0 && !containsMIMEFoldASCII(rawQuery, "%5b") &&
				isSingleQueryMethodOverride(rawQuery) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocQuery)
			}
			if len(body) > 0 && len(rawCT) >= 9 && (multipart || rawCTFlags.has(plans.CTBoundary)) {
				if (rawCTFlags.has(plans.CTDashBoundary) && (bytes.HasSuffix(rawCT, []byte("boundary=--")) || bytes.HasSuffix(rawCT, []byte(`boundary="--"`)))) ||
					hasRecordMultipartBoundaryAnomaly(rawCT, body) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
				}
			}
			if hasTE && requestHead.Identity && bytes.Contains(body, []byte("\r\n0\r\n\r\n")) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if hasTE && isChunkedReq && bytes.HasPrefix(trimASCIISpaceBytes(body), []byte("--")) &&
				containsMIMEFoldASCII(body, "content-disposition: form-data;") {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if requestMedia.has(plans.CTText) && len(body) >= 24 &&
				(body[0] == ' ' || body[0] == '\t' || body[0] == '\r' || body[0] == '\n') &&
				hasEmbeddedHTTPRequestLine(body) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleEmbeddedRequest
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if hasTE && isChunkedReq && bytes.Contains(body, []byte("\r\n0\r\n:")) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if fd.Method == "GET" && !hasCL && !hasTE {
				if tb := trimASCIISpaceBytes(body); len(tb) > 0 && hasHeaderAfterBlankLine(tb) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
				}
			}
		}
		if (hasCL && hasTE) || clCount > 1 {
			if screen != nil {
				pBatch.stats.mark(HTTPFramingConflict)
			}
			wafBypassHdr = 1.0 // CL+TE or duplicate CL+CL HTTP Request Smuggling signature
			if hasCL && hasTE {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLTEDesync
				if hasEmbeddedHTTPRequestLine(body) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleEmbeddedRequest
				}
				slot := pBatch.wireIntegrity.teSlot
				if slot < 0 {
					slot = pBatch.wireIntegrity.clSlot
				}
				if slot < 0 && len(rawTE) > 0 && (screen == nil || (len(rawTE) <= decodeBytes && !screen.skipRegion(LocHeader, len(rawTE)))) {
					prev := len(pBatch.slots)
					addHeaderParam("transfer-encoding", rawTE)
					if len(pBatch.slots) > prev {
						slot = len(pBatch.slots) - 1
						pBatch.wireIntegrity.teSlot = slot
					}
				}
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, slot, LocHeader)
			}
		}

		if hasCL && !hasTE && declaredSize != len(body) {
			pBatch.stats.mark(HTTPBodyLengthMismatch)
			if screen != nil && (pBatch.wireIntegrity.trust&HTTPTrustRouteOverride) != 0 && declaredSize >= 0 {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
			} else if screen != nil && declaredSize > len(body)+20 && len(body) > 0 && len(body) <= 64 {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
			}
			if declaredSize >= 0 && len(body) > declaredSize && (hasEmbeddedHTTPRequestLine(body[declaredSize:]) ||
				(!bytes.HasPrefix(trimASCIISpaceBytes(body[declaredSize:]), []byte("X-R")) &&
					(containsMIMEFoldASCII(body, "role=admin") || containsMIMEFoldASCII(body, "admin=1") || containsMIMEFoldASCII(body, "admin=true")))) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleEmbeddedRequest
				wafBypassHdr = 1.0
				surplus := body[declaredSize:min(len(body), declaredSize+1024)]
				if screen == nil || (len(surplus) <= decodeBytes && !screen.skipRegion(LocBody, len(surplus))) {
					prev := len(pBatch.slots)
					pBatch.addWholeValue(LocBody, "_smuggled", reqSliceString(rawReq, reqStr, surplus), surplus)
					if len(pBatch.slots) > prev {
						pBatch.wireIntegrity.recordEmbeddedSmuggle(len(pBatch.slots)-1, LocBody)
					}
				}
			} else if screen != nil && declaredSize >= 8 && declaredSize < len(body) && declaredSize <= maxProofBytes {
				ent := trimASCIISpaceBytes(body[:declaredSize])
				var ep scalarProof
				if len(ent) >= 8 && ent[0] == '{' {
					ep = structuredArgument(ent)
					if ep.family == "" {
						ep = jsonParserDifferential(ent, true)
					}
				}
				if ep.family == "" {
					ep = hppAssignmentListProof(ent, true)
				}
				if ep.family != "" {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
				}
			}
		}
		if screen != nil && screen.regions.framing.WireMessage && len(body) != 0 && !hasCL && !hasTE {
			// Preserve evidence from the surplus bytes while reporting
			// the ambiguous message boundary (RFC 9112 section 6.3).
			pBatch.stats.mark(HTTPBodyLengthMismatch)
			if hasEmbeddedHTTPRequestLine(body) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleEmbeddedRequest
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
		}
		if screen != nil && screen.regions.publishedBytes != 0 {
			screen.regions.publishedBytes = 0
			// Only a canonical origin-form GET with no request entity.
			// Record the whole query length to catch extra parameters,
			// including empty pairs that do not produce a region.
			if len(rawQuery) > 0 && bytes.HasPrefix(reqLine, []byte("GET /")) &&
				len(reqLine) == 4+len(target)+9 && bytes.HasSuffix(reqLine, []byte(" HTTP/1.1")) &&
				len(body) == 0 && !hasTE && len(reqContentEncoding) == 0 && wafBypassHdr == 0 && fd.Host != "" {
				screen.regions.publishedBytes = len(rawQuery)
			}
		}
		// Protocol-layer body de-obfuscation (chunked -> gzip/deflate -> UTF-16/UTF-7), zero cost on plain HTTP.
		isBinaryRPC := requestMedia.isRPC(screen != nil)
		reqBody := body
		reqBodyDecoded := false
		var source *httpBodySource
		if screen != nil {
			source = screen.regions.source
			if source != nil && body != nil {
				source.BodyStart = len(rawReq) - len(body)
			}
		}
		if isChunkedReq && (screen != nil || len(reqBody) > 0) {
			if dec, microChunks, ok := readHTTPChunks(reqBody, decodeBytes, screen); ok {
				reqBody = dec
				reqBodyDecoded = true
				if source != nil {
					source.Dechunked = true
				}
				if microChunks >= 4 && wafBypassHdr < 0.78 {
					wafBypassHdr = 0.78
				}
			} else {
				pBatch.stats.mark(HTTPChunkFraming)
			}
		}
		if screen != nil {
			if dec, ok := screen.decodeContent(reqBody, reqContentEncoding); ok {
				reqBody, reqBodyDecoded = dec, true
				if source != nil {
					source.Inflated = true
				}
			}
		} else if len(reqContentEncoding) > 0 || hasGzipHeader(reqBody) || hasZlibHeader(reqBody) {
			if dec, ok := decompressHTTPBodyBounded(reqBody, reqContentEncoding, decodeBytes); ok {
				reqBody, reqBodyDecoded = dec, true
			}
		}
		// A multipart body has independent per-part encodings. Charset
		// guessing over the envelope can corrupt delimiters and file bytes.
		media := screen != nil && len(reqBody) > 0 && requestMedia.has(plans.CTImage|plans.CTBinary) && screen.screenMedia(reqBody)
		if !media && !multipart && !isBinaryRPC && (len(reqBody) >= 4 || screen != nil && len(reqBody) > 0) {
			if screen != nil && screen.regions != nil && screen.regions.fold.enabled {
				fold := &screen.regions.fold
				fold.base = len(rawReq) - len(reqBody)
				fold.enabled = !reqBodyDecoded && len(reqBody) > 0 && fold.base >= 0 && &rawReq[fold.base] == &reqBody[0]
			}
			dec, changed, issue := screen.normalizeCharset(reqBody, fd.ContentType, decodeBytes, screen != nil)
			if screen != nil && issue != 0 {
				pBatch.stats.mark(issue)
			}
			if changed {
				reqBody, reqBodyDecoded = dec, true
				if source != nil {
					source.Transcoded = true
				}
			}
		}
		if screen != nil && !reqBodyDecoded && !hasTE && len(reqContentEncoding) == 0 &&
			(isBinaryRPC && screen.regions.framing.RestoreLatin1Binary || multipart && screen.regions.framing.ProtobufPart && rawCTFlags.has(plans.CTMultipartExact)) {
			if dec := screen.recordProto(reqBody); dec != nil {
				reqBody, reqBodyDecoded = dec, true
				if source != nil {
					source.Transcoded = true
				}
			}
		}
		if screen != nil && screen.regions.framing.Base64JSON &&
			screen.stats.Issues&(HTTPTransferCoding|HTTPChunkFraming|HTTPContentCoding|HTTPCharsetError|HTTPBodyDecodeLimit) == 0 {
			if dec := screen.decodeJSONEnvelope(reqBody, requestMedia.has(plans.CTPlainJSON)); dec != nil {
				if reqBodyDecoded {
					screen.stats.DecodedBytes += len(reqBody)
				}
				if source != nil {
					source.Base64JSONBytes = len(reqBody)
				}
				reqBody, reqBodyDecoded = dec, true
			}
		}
		if source != nil {
			source.entity, source.EntityBytes = reqBody, len(reqBody)
		}
		bodyTrim := trimASCIISpaceBytes(reqBody)
		if reqBodyDecoded {
			sc.batch.stats.DecodedBytes += len(reqBody)
		}
		switch {
		case isBinaryRPC || multipart:
			bodyTrim = reqBody
		case media:
			bodyTrim = nil // the media program has accounted for the body
		}
		// Edge whitespace in a form belongs to its first key or last value.
		// Keep the trimmed view for sniffing conflicting structured bodies.
		bodyData := bodyTrim
		if screen != nil && !media && len(bodyTrim) != len(reqBody) {
			if requestMedia.has(plans.CTForm) {
				bodyData = reqBody
			}
		}
		httpBlock[Dim2xHTTPWAFBypassHdr-88] = float32(wafBypassHdr)
		// Keep the terminal byte in the scanned value. Bind any possible
		// terminator to the entire untransformed, explicitly sized entity.
		if screen != nil && len(body) >= 2 && len(body) <= 5 && body[len(body)-1] == 0 &&
			m == "POST" && !markerConflict && originHost != nil && len(uaBytes) != 0 && fd.Host != "" &&
			(string(fetchMode) == "no-cors" || string(fetchMode) == "cors") &&
			clCount == 1 && declaredSize == len(body) && !hasTE && len(reqContentEncoding) == 0 &&
			!reqBodyDecoded && len(bodyTrim) == len(body) && !screen.regions.contentDecoded &&
			(len(body) == 2 && rawCT == nil && pingTarget == nil ||
				requestMedia.has(plans.CTPing) && string(fetchMode) == "no-cors" &&
					(bytes.HasPrefix(pingTarget, []byte("https://")) || bytes.HasPrefix(pingTarget, []byte("http://"))) &&
					httpEqualFold(body[:len(body)-1], fd.ContentType[len("text/"):])) {
			screen.regions.markerBytes = uint8(len(body))
		}
		pathSc, uaSc, bodySc, originSc := sc.projectRequest(pathProjection, uaBytes, bodyData, originHost, screen != nil, &pBatch.stats)
		if originSc != nil {
			// Corroborate a page domain before considering timing metadata.
			// Neither header establishes a trusted caller.
			if screen != nil && m == "POST" && !markerConflict && !repeatedReferer && fd.Host != "" &&
				len(uaBytes) > 0 && string(fetchMode) == "cors" && wafBypassHdr == 0 &&
				clCount == 1 && declaredSize == len(body) && !hasTE && reqContentEncoding == nil &&
				!reqBodyDecoded && !screen.regions.contentDecoded && !originSc.HasFlag(hr.httpWireFlags.hostSSRFOrOAST) &&
				requestMedia.has(plans.CTMultipartExact|plans.CTJSONExact) &&
				bytes.HasPrefix(origin, []byte("https://")) && len(referer) == len(origin)+1 &&
				bytes.HasPrefix(referer, origin) && referer[len(origin)] == '/' {
				screen.regions.timingHost = originHost
			}
			finishOrigin(originSc)
		}
		scorePathSignals2x(pathSc, m, &httpBlock)
		// Keep the original path as a screening region if separators
		// could split a single expression. Never join separate path
		// slots, or alter the legacy endpoint template and depth.
		if pathSc != nil && (pathSc.HasFlag(hr.pathFlags.sensitive) || pathProjection.facts.WindowByte == '~' ||
			screen != nil && len(rawPath) >= 7 && rawPath[0] == '/' && rawPath[1] == '/' && pathProjection.normal.family != "" ||
			screen != nil && len(rawPath) <= maxNumericView && pathSc.HasFlag(hr.pathFlags.commentGap) && secVecSQLExprPlan.EvalCommentPathBytes(rawPath)) {
			// Keep the original path/query/header order after deferred path scoring.
			pBatch.insertWholeValue(pathSlots, LocPath, "_uri_path", fd.RawPath, rawPath)
		}
		scoreUserAgent2xBytes(uaSc, hasAcceptLang, hasSecFetch, hdrCount, &httpBlock)
		pBatch.formHint = bodySc != nil && bodySc.HasFlag(hr.httpWireFlags.bodyMarker) && bodySc.HasFlag(hr.httpWireFlags.bodyDispHdr)
		// Request Body
		if screen != nil && len(bodyTrim) == 0 && len(reqBody) > 0 && !media {
			if jsonType, _ := requestMedia.json(); jsonType {
				pBatch.stats.mark(HTTPJSONFraming)
			}
		}
		if len(bodyData) > 0 {
			reqBaseForBody := rawReq
			reqStrForBody := reqStr
			if screen != nil && (reqBodyDecoded || (len(reqContentEncoding) != 0 && pBatch.stats.DeclaredCodingMismatches == 0) || hasTE || isBinaryRPC) {
				pBatch.regions.bulkLimit = 0
			}
			if reqBodyDecoded {
				reqBaseForBody = nil
				reqStrForBody = ""
				if pBatch.regions != nil {
					reqBaseForBody = bodyData
					reqStrForBody = pBatch.fieldString(bodyData)
				}
			}
			flags := hr.httpWireFlags
			pBatch.jsonLDKnown = len(bodyTrim) <= 2048
			pBatch.jsonLD = bodySc.HasFlag(flags.jsonLDContext) && bodySc.HasFlag(flags.jsonLDSchema)
			bodyLimit := 24
			if pBatch.regions != nil {
				bodyLimit = math.MaxInt
			}
			extractProjectedBody(bodyTrim, bodyData, reqBaseForBody, reqStrForBody, fd.ContentType, projectEntity(plans.RequestHead(), &requestHead, requestMedia), rawCT, pBatch, &sketch, bodyLimit)
			scoreBodySemanticSignals2x(bodyData, bodySc, &httpBlock)
		}
		if float32(isUpload) > httpBlock[Dim2xHTTPIsUpload-88] {
			httpBlock[Dim2xHTTPIsUpload-88] = float32(isUpload)
		}
		if screen != nil {
			if isChunkedReq && hasEmbeddedHTTPRequestLine(reqBody) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleEmbeddedRequest
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if fd.Method == "POST" && len(rawQuery) > 0 && pBatch.regions.indexReplacement == 0 &&
				requestMedia.has(plans.CTFormPrefix) {
				if rep := findCrossLocationQueryFormConflict(pBatch); rep > 0 {
					pBatch.regions.indexReplacement = rep
				}
			}
			if w := &pBatch.wireIntegrity; w.alertKind != wireAlertNone && (w.alertSlot < 0 || w.alertSlot >= len(pBatch.slots)) {
				if len(pBatch.slots) > 0 {
					w.alertSlot = 0
				} else if len(rawReq) > 0 && decodeBytes > 0 {
					proto := rawReq[:1]
					pBatch.addWholeValue(LocPath, "_protocol", reqSliceString(rawReq, reqStr, proto), proto)
					if len(pBatch.slots) > 0 {
						w.alertSlot = len(pBatch.slots) - 1
					}
				}
			}
			if w := &pBatch.wireIntegrity; w.fallbackKind != wireAlertNone && (w.fallbackSlot < 0 || w.fallbackSlot >= len(pBatch.slots)) {
				if len(pBatch.slots) > 0 {
					w.fallbackSlot = 0
				} else if len(rawReq) > 0 && decodeBytes > 0 {
					proto := rawReq[:1]
					pBatch.addWholeValue(LocPath, "_protocol", reqSliceString(rawReq, reqStr, proto), proto)
					if len(pBatch.slots) > 0 {
						w.fallbackSlot = len(pBatch.slots) - 1
					}
				}
			}
		}
		pBatch.stats.Smuggling |= pBatch.wireIntegrity.smuggling
		pBatch.stats.TrustHeaders |= pBatch.wireIntegrity.trust
		if pBatch.regions != nil {
			pBatch.regions.block = httpBlock
			return
		}
		if len(pBatch.overflow) > 0 {
			pBatch.prepareOverflow()
		}
		if len(pBatch.rawSlices) > 0 {
			sc.vecs = sc.operands.submit(pBatch, sc.vecs)
			if len(pBatch.overflow) > 0 {
				pBatch.finishOverflow(sc.vecs)
			}
		}
		if n := len(pBatch.slots); n > 0 {
			if cap(params) < n {
				params = make([]ParamSlot, n)
			} else {
				params = params[:n]
			}
			for i, f := range pBatch.slots {
				slot := &params[i]
				slot.Location, slot.Name, slot.Value = f.loc, f.name, f.value
				source := &sc.vecs[i]
				if pBatch.views != nil && pBatch.views.source == modelParameter {
					source = pBatch.pool.get(pBatch.pool.direct, i, source)
				}
				slot.Vec2x = *source
				slot.Vec = slot.Vec2x.ToPVec()
			}
			fd.Params = params
		} else if hasFields {
			fd.Params = []ParamSlot{}
		}
		if pBatch.views != nil {
			pBatch.views.build(fd, &httpBlock, pBatch)
		}
		scoreParamKeySignals2x(fd.Params, &httpBlock)
		clear(pBatch.rawSlices)
		clear(pBatch.sliceStack[:])
		clear(pBatch.slots)
		pBatch.slots = pBatch.slots[:0]
	}

	// Pool parameter vectors [0..87] via Max-Margin Pooling
	var pooled88 [88]float32
	if len(fd.Params) > 0 {
		pooled88 = sc.batch.pool.aggregate(fd.Params, &httpBlock)
		copy(fd.AggPayloadVec[:], pooled88[:DimPVec])
	}

	// ==================== 2. Parse HTTP Response ====================
	if len(rawResp) > 0 {
		httpBlock[Dim2xHasRespCtx-88] = 1.0
		var body []byte
		authChal := 0.0
		exportHdr := 0.0

		var start plans.StartLine
		var responseHead plans.Head
		_, remLines := responseHead.SplitStart(plans.ResponseHead(), rawResp, &start)
		status := start.Code
		fd.StatusCode = status
		sClass := status / 100
		if sClass >= 0 && sClass <= 9 {
			var sTok [5]byte
			sTok[0] = 'S'
			sTok[1] = ':'
			sTok[2] = byte('0' + sClass)
			sTok[3] = 'x'
			sTok[4] = 'x'
			sketch.addBytes(sTok[:])
		} else {
			sketch.addStr("S:" + strconv.Itoa(sClass) + "xx")
		}
		switch {
		case status >= 200 && status < 300:
			httpBlock[Dim2xHTTPStatus2xx3xx-88] = 1.0
		case status >= 300 && status < 400:
			httpBlock[Dim2xHTTPStatus2xx3xx-88] = 0.5
		case status == 401 || status == 403:
			httpBlock[Dim2xHTTPStatus401403-88] = 1.0
		case status == 404:
			httpBlock[Dim2xHTTPStatus404-88] = 1.0
		case status >= 400 && status < 500:
			httpBlock[Dim2xHTTPStatus404-88] = 0.80
		case status >= 500 && status < 600:
			httpBlock[Dim2xHTTPStatus5xx-88] = 1.0
		}

		var kLowStack [48]byte
		var field ragel.PropertyLine
		var control plans.Control
		var respContentEncoding []byte
		var responseMedia httpMedia
		for len(remLines) > 0 {
			var ln []byte
			ln, remLines, _ = responseHead.SplitHeader(remLines, kLowStack[:], true, &field, &control)
			if len(ln) == 0 {
				body = remLines
				break
			}
			if field.Delimiter <= 0 {
				continue
			}
			sketch.recordHash(field.Hash)
			vBytes := field.Value(ln)
			switch field.Role {
			case plans.HeaderContentType:
				fd.RespContentType, responseMedia, _ = (*httpParamBatch)(nil).consumeMedia(vBytes, &control)
			case plans.HeaderContentEncoding:
				respContentEncoding = vBytes
			case plans.HeaderSetCookie:
				sc.batch.stats.consumeSetCookie(control.Parameters)
			case plans.HeaderChallenge:
				authChal = 0.85
			case plans.HeaderLocation:
				if control.Lo != 0 {
					authChal = 0.75
				}
			case plans.HeaderDisposition:
				if control.Lo != 0 {
					exportHdr = 0.92
				}
			}
		}
		if float32(authChal) > httpBlock[Dim2xHTTPStatus401403-88] {
			httpBlock[Dim2xHTTPStatus401403-88] = float32(authChal)
		}

		respBody := body
		respDecoded := false
		if responseHead.ContainsChunked && len(respBody) > 0 {
			if dec, _, ok := decodeChunkedHTTPBody(respBody, maxDeobfuscatedHTTPBodyBytes); ok {
				respBody = dec
				respDecoded = true
			}
		}
		if len(respBody) >= 2 && (len(respContentEncoding) > 0 || (len(respBody) >= 3 && respBody[0] == 0x1f && respBody[1] == 0x8b && respBody[2] == 0x08)) {
			if dec, ok := decompressHTTPBodyBounded(respBody, respContentEncoding, maxDeobfuscatedHTTPBodyBytes); ok {
				respBody = dec
				respDecoded = true
			}
		}
		if respDecoded {
			sc.batch.stats.DecodedBytes += len(respBody)
		}
		effRespLen := len(respBody)
		if len(body) > effRespLen {
			effRespLen = len(body)
		}

		respLog := math.Log1p(float64(effRespLen)) / math.Log1p(131072.0)
		amp := 0.0
		if len(rawReq) > 0 && effRespLen > 256 {
			diff := math.Log1p(float64(effRespLen)) - math.Log1p(float64(len(rawReq)))
			if diff > 0 {
				amp = diff / 5.5
			}
		}
		lat := 0.0
		if meta.LatencyMs > 120 {
			lat = math.Log1p(meta.LatencyMs) / math.Log1p(10000.0)
		}
		httpBlock[Dim2xHTTPRespAmpDump-88] = clamp01(math.Max(math.Max(respLog*0.75, amp*0.85), math.Max(lat*0.55, exportHdr)))

		sc.analyzeProjectedResponse(respBody, projectEntity(plans.ResponseHead(), &responseHead, responseMedia), &httpBlock, &sketch)

		// Joint Request-Response Attack Coupling [Dim2xHTTPCoupling = 117]
		reqAtk := math.Max(float64(httpBlock[Dim2xHTTPMaxParamAtk-88]), float64(httpBlock[Dim2xHTTPDebugProbe-88]))
		respBad := math.Max(
			math.Max(float64(httpBlock[Dim2xHTTPEchoCmd-88]), float64(httpBlock[Dim2xHTTPLeakStackSQL-88])),
			math.Max(float64(httpBlock[Dim2xHTTPLeakSecret-88]), float64(httpBlock[Dim2xHTTPLeakDirList-88])),
		)
		if httpBlock[Dim2xHTTPStatus2xx3xx-88] >= 0.9 && (exportHdr > 0.5 || httpBlock[Dim2xHTTPRespAmpDump-88] > 0.72) {
			if reqAtk > 0.40 || httpBlock[Dim2xHTTPIsBulkExport-88] > 0.5 || httpBlock[Dim2xHTTPIsAdmin-88] > 0.5 {
				reqAtk = math.Max(reqAtk, 0.75)
				respBad = math.Max(respBad, 0.80)
			}
		}
		httpBlock[Dim2xHTTPCoupling-88] = clamp01(math.Sqrt(reqAtk * respBad))

		// Encrypted WebShell (Behinder/Godzilla/AntSword) non-browser POST -> 200 compact high-entropy interaction [119]
		if fd.Method == "POST" && dynamicRequestPath && httpBlock[Dim2xHTTPBrowserUA-88] < 0.6 &&
			httpBlock[Dim2xHTTPStatus2xx3xx-88] >= 0.9 && httpBlock[Dim2xHTTPRespIsHTML-88] == 0 {
			if pooled88[DimB64JWTLike] >= 0.70 || pooled88[DimShannonEntropy] >= 0.68 || pooled88[DimPrimWebShellCode] >= 0.5 {
				httpBlock[Dim2xHTTPWebShellInteract-88] = 0.92
			}
		}
	}

	// ==================== 3. Opaque Route/Header/Schema Sketch [120..127] ====================
	sketch.finish(httpBlock[Dim2xHTTPSketchStart-88 : Dim2xHTTPSketchStart-88+Dim2xHTTPSketchCount])

	// Assemble whole-flow Vec2x AND stamp HTTP context + param_loc_code onto every ParamSlot.Vec2x!
	copy(fd.Vec2x[:88], pooled88[:])
	copy(fd.Vec2x[88:128], httpBlock[:])
	fd.Vec2x[Dim2xParamLocCode] = 0.0 // 0.0 = whole-transaction aggregate
	if len(rawReq) > 0 && sc.batch.pool.unavailable {
		// A required joint operand cannot be reconstructed from the value.
		markUnavailable(fd.Vec2x[:])
		markUnavailable(fd.AggPayloadVec[:])
	}

	for i := range fd.Params {
		copy(fd.Params[i].Vec2x[88:128], httpBlock[:])
		fd.Params[i].Vec2x[Dim2xParamLocCode] = encodeParamLocation(fd.Params[i].Location)
		// Prevent sibling parameter contamination: scale per-slot MaxParamAtk & Coupling by this slot's own payload risk!
		ownAtk := maxParamSlotAttack(&fd.Params[i].Vec2x)
		if ownAtk < 0.15 && fd.Params[i].Vec[DimQuoteImbalance] < 0.40 && fd.Params[i].Vec[DimWeirdWhitespace] < 0.50 {
			fd.Params[i].Vec2x[Dim2xHTTPMaxParamAtk] = ownAtk
			fd.Params[i].Vec2x[Dim2xHTTPCoupling] = 0
			fd.Params[i].Vec2x[Dim2xHTTPEchoCmd] = 0
			fd.Params[i].Vec2x[Dim2xHTTPLeakStackSQL] = 0
			fd.Params[i].Vec2x[Dim2xHTTPLeakSecret] = 0
		}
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

func hasDynamicScriptExt(rawPath []byte) bool {
	return httpHasSuffixFold(rawPath, ".php") || httpHasSuffixFold(rawPath, ".jsp") || httpHasSuffixFold(rawPath, ".jspx") ||
		httpHasSuffixFold(rawPath, ".asp") || httpHasSuffixFold(rawPath, ".aspx") || httpHasSuffixFold(rawPath, ".ashx")
}

func (b *httpParamBatch) lowerContentType(vBytes []byte) string {
	ct, _, _ := b.projectMedia(vBytes)
	return ct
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

func browserOriginHost(val []byte) ([]byte, bool) {
	s := trimASCIISpaceBytes(val)
	if len(s) == 0 || (len(s) == 4 && httpHasPrefixFold(s, "null")) {
		return nil, true
	}
	if len(s) > 160 || authorityDelimiters.Contains(s) {
		return nil, false
	}
	var hostPort []byte
	switch {
	case httpHasPrefixFold(s, "https://"):
		hostPort = s[8:]
	case httpHasPrefixFold(s, "http://"):
		hostPort = s[7:]
	default:
		return nil, false
	}
	if len(hostPort) == 0 || bytes.IndexByte(hostPort, '/') >= 0 {
		return nil, false
	}
	if httpHasPrefixFold(hostPort, "0x") || bytes.HasPrefix(hostPort, []byte("0177")) {
		return nil, false
	}
	return hostPort, true
}

func encodeMethodRisk(m string) float32 {
	switch m {
	case "GET", "HEAD", "OPTIONS":
		return 0.15
	case "POST":
		return 0.65
	case "PUT", "PATCH":
		return 0.80
	case "DELETE":
		return 0.92
	default:
		return 1.0
	}
}

// The delayed origin and path slots carry the very same source
// spelling as their public values, even when the string is owned.
func (b *httpParamBatch) insertWholeValue(i int, loc ParamLocation, name, val string, raw []byte) {
	n := len(b.slots)
	b.addBytes(loc, name, val, raw)
	if len(b.slots) == n {
		return
	}
	if keys := b.keyPlan; keys != nil {
		keys.insert(i)
	}
	moveLastTo(b.slots, i)
	moveLastTo(b.rawSlices, i)
	// A deferred field shifts every following slot, including an already
	// committed assignment. Its position in the evidence pool is stable.
	if i < len(b.pool.direct) {
		b.pool.direct = append(b.pool.direct, 0)
		moveLastTo(b.pool.direct, i)
	}
	if ragel.WorkEnabled && b.regions != nil && b.regions.work != nil {
		b.regions.work.insert(i)
	}
	for j := len(b.projectedSlots) - 1; j >= 0 && b.projectedSlots[j] >= i; j-- {
		b.projectedSlots[j]++
	}
	if b.views != nil {
		moveLastTo(b.views.fields, i)
	}
	b.wireIntegrity.onInsert(i)
}

func moveLastTo[T any](s []T, index int) {
	last := s[len(s)-1]
	copy(s[index+1:], s[index:len(s)-1])
	s[index] = last
}

var pathParamNames = [16]string{
	"path.0", "path.1", "path.2", "path.3",
	"path.4", "path.5", "path.6", "path.7",
	"path.8", "path.9", "path.10", "path.11",
	"path.12", "path.13", "path.14", "path.15",
}

func pathIndexName(i int) string {
	if i >= 0 && i < len(pathParamNames) {
		return pathParamNames[i]
	}
	return "path." + strconv.Itoa(i)
}

func normalizePathPrefix(rawPath, reqBase []byte, reqStr string, tplBuf []byte, pb *httpParamBatch, cursor *ragel.PathBatch) (endpoint []byte, depth, dynCount int) {
	projection := &pb.wireIntegrity.path
	*projection = httpPathProjection{}
	screen := pb.regions != nil && pb.regions.screen
	prefixLen := len(tplBuf)

	addPath := func(index int, val []byte) {
		if pb.regions != nil || len(pb.slots) < 48 {
			pb.addWholeValue(LocPath, pathIndexName(index), reqSliceString(reqBase, reqStr, val), val)
		} else if pb.reserveOverflow(LocPath, len(val), val) {
			pb.addWholeOverflow(LocPath, pathIndexName(index), reqSliceString(reqBase, reqStr, val), val)
		}
	}
	var v ragel.PathSegment
	embedded := false
	for {
		ok, err := cursor.Next(rawPath, &v)
		if err != nil {
			panic(err)
		}
		if !ok {
			projection.commit(cursor.Facts(), rawPath, screen)
			break
		}
		if !v.More {
			projection.commit(cursor.Facts(), rawPath, screen)
		}
		if embedded {
			if !v.More {
				break
			}
			continue
		}
		segStart, segEnd, mask, plus, curIdx := v.Start, v.End, v.Tags, v.Count, v.Index
		seg := rawPath[segStart:segEnd]

		// Preserve path-embedded URLs (e.g. /preview/http://169.254.169.254/latest or /proxy/https%3A//...)
		// as a single intact LocPath parameter instead of shattering scheme and authority across '/' splits!
		if v.More && v.Has(vecplan.PathEmbedded) && (v.Last != ':' || v.Classes&vecplan.PathScheme != 0) {
			projection.proxy = segStart == 1 && v.Classes&vecplan.PathHTTPScheme != 0 && segEnd+1 < len(rawPath) && rawPath[segEnd+1] == '/'
			emb := rawPath[segStart:]
			depth++
			dynCount++
			tplBuf = append(tplBuf, "/{suspect}"...)
			addPath(curIdx, emb)
			if pb.regions != nil && pb.regions.screen {
				pb.regions.pathField = len(pb.slots)
			}
			embedded = true
			continue
		}

		before := len(pb.slots)
		depth++
		switch {
		case mask&plans.PathNonDigit == 0:
			tplBuf = append(tplBuf, "/{int}"...)
			dynCount++
			addPath(curIdx, seg)
		case v.UUID:
			tplBuf = append(tplBuf, "/{uuid}"...)
			dynCount++
			addPath(curIdx, seg)
		case len(seg) >= 16 && mask&plans.PathNonHex == 0:
			tplBuf = append(tplBuf, "/{hex}"...)
			dynCount++
			addPath(curIdx, seg)
		case mask&plans.PathSpecial != 0 || v.Classes&vecplan.PathParent != 0 || hostAuthoritySegment(seg, &v):
			tplBuf = append(tplBuf, "/{suspect}"...)
			dynCount++
			addPath(curIdx, seg)
		default:
			// Extra screening regions do not change the endpoint template,
			// dynamic segment count or legacy embedding. Charge the usual
			// field and byte budgets and preserve the original spelling.
			if pb.regions != nil && pb.regions.screen && ((plus >= 2 && len(seg) >= 6) || pathBase64Candidate(&v) || !v.More && projection.upload.family != "") {
				addPath(curIdx, seg)
			}
			tplBuf = append(tplBuf, '/')
			if mask&(plans.PathHigh|plans.PathNeedsFold) == 0 {
				tplBuf = append(tplBuf, seg...)
			} else if mask&plans.PathHigh != 0 {
				tplBuf = append(tplBuf, strings.ToLower(string(seg))...)
			} else {
				n := len(tplBuf)
				tplBuf = append(tplBuf, seg...)
				for i := n; i < len(tplBuf); i++ {
					tplBuf[i] = asciiLowerLUT[tplBuf[i]]
				}
			}
		}
		if segEnd == len(rawPath) && pb.regions != nil && pb.regions.screen {
			pb.regions.pathLeaf = len(seg)
			if len(pb.slots) > before {
				pb.regions.pathField = len(pb.slots)
			}
		}
		if !v.More {
			break
		}
	}
	if screen {
		f := &projection.facts
		const rawCandidates = 1<<vecplan.PathSensitiveSuffix | 1<<vecplan.PathSensitiveComposite | 1<<vecplan.PathSensitiveContains | 1<<vecplan.PathComment
		if len(pb.slots) > 0 || len(rawPath) >= 2 && rawPath[0] == '/' && rawPath[1] == '/' ||
			f.Counts[0] > 0 || f.WindowSeen&rawCandidates != 0 || f.WindowByte == '~' {
			projection.normal = pathNormalizationProofMasked(rawPath, true, &f.Mask)
		}
	}
	if len(tplBuf) == prefixLen {
		return append(tplBuf, '/'), depth, dynCount
	}
	return tplBuf, depth, dynCount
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

func scorePathSignals2x(sc *httpProtocolFlags, method string, hb *[40]float32) {
	if sc == nil {
		return
	}
	hr := getRulesEngine().http()

	if sc.HasFlag(hr.pathFlags.staticExt) {
		hb[Dim2xHTTPIsStaticExt-88] = 1.0
	}
	if sc.HasFlag(hr.pathFlags.authLogin) {
		hb[Dim2xHTTPIsAuthLogin-88] = 0.95
	}
	if sc.HasFlag(hr.pathFlags.bulkExport) {
		hb[Dim2xHTTPIsBulkExport-88] = 0.95
	}
	if (method == "POST" || method == "PUT") && sc.HasFlag(hr.pathFlags.upload) {
		hb[Dim2xHTTPIsUpload-88] = 0.85
	}
	if sc.HasFlag(hr.pathFlags.webhookRPC) {
		hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
	}
	if sc.HasFlag(hr.pathFlags.admin) {
		if hb[Dim2xHTTPIsAuthLogin-88] >= 0.9 || hb[Dim2xHTTPIsBulkExport-88] >= 0.9 {
			hb[Dim2xHTTPIsAdmin-88] = 0.35
		} else {
			hb[Dim2xHTTPIsAdmin-88] = 0.92
		}
	}
	if sc.HasFlag(hr.pathFlags.debugProbe) {
		hb[Dim2xHTTPDebugProbe-88] = 0.95
		if hb[Dim2xHTTPIsAdmin-88] > 0.30 {
			hb[Dim2xHTTPIsAdmin-88] = 0.25
		}
	} else if sc.HasFlag(hr.pathFlags.debugMetrics) {
		hb[Dim2xHTTPDebugProbe-88] = 0.22
	}
}

func scoreBodySemanticSignals2x(sample []byte, tsc *httpProtocolFlags, hb *[40]float32) {
	hr := getRulesEngine().http()
	isUpload := tsc.HasFlag(hr.httpWireFlags.bodyFormDisp) && tsc.HasFlag(hr.httpWireFlags.bodyFilename)
	isRPC := tsc.HasFlag(hr.httpWireFlags.bodyRPCQuery) || (len(sample) > 2 && sample[0] == '[' && tsc.HasFlag(hr.httpWireFlags.bodyQueryKey))
	if isUpload {
		hb[Dim2xHTTPIsUpload-88] = 1.0
	}
	if isRPC {
		if hb[Dim2xHTTPIsWebhookRPC-88] < 0.95 {
			hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
		}
	}
}

func scoreParamKeySignals2x(params []ParamSlot, hb *[40]float32) {
	var stackKey [32]byte
	for i := range params {
		p := &params[i]
		if p.Location == LocHeader || p.Location == LocCookie || len(p.Name) > 20 {
			continue
		}
		kl := stackKey[:len(p.Name)]
		for j := 0; j < len(p.Name); j++ {
			kl[j] = asciiLowerLUT[p.Name[j]]
		}
		switch string(kl) {
		case "password", "passwd", "pass", "pwd", "grant_type", "client_secret", "otp", "totp":
			if hb[Dim2xHTTPIsAuthLogin-88] < 0.92 {
				hb[Dim2xHTTPIsAuthLogin-88] = 0.92
			}
		case "jsonrpc":
			hb[Dim2xHTTPIsWebhookRPC-88] = 1.0
		case "limit", "page_size", "rows":
			if n, ok := parsePositiveIntFast(p.Value); ok && n >= 1000 {
				if hb[Dim2xHTTPIsBulkExport-88] < 0.88 {
					hb[Dim2xHTTPIsBulkExport-88] = 0.88
				}
			}
		}
	}
}

func parsePositiveIntFast(s string) (int, bool) {
	if len(s) == 0 || len(s) > 12 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

func hasSuspiciousOverflowBytes(b []byte) bool {
	for _, c := range b {
		switch c {
		case '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '/', '\\', '%':
			return true
		}
	}
	return containsMIMEFoldASCII(b, "__proto__") || containsMIMEFoldASCII(b, "constructor")
}

func hasHeaderAfterBlankLine(tb []byte) bool {
	ln, rest, _ := takeOperand(tb, '\n')
	ln = trimASCIISpaceBytes(ln)
	if len(trimASCIISpaceBytes(rest)) != 0 {
		return false
	}
	hk, hv, colon := takeOperand(ln, ':')
	if !colon || len(trimASCIISpaceBytes(hv)) == 0 {
		return false
	}
	hk = trimASCIISpaceBytes(hk)
	return httpEqualFold(hk, "connection") || httpEqualFold(hk, "transfer-encoding") ||
		httpEqualFold(hk, "content-length") || httpEqualFold(hk, "host")
}

func scoreUserAgent2xBytes(sc *httpProtocolFlags, hasAcceptLang, hasSecFetch bool, hdrCount int, hb *[40]float32) {
	if sc == nil {
		hb[Dim2xHTTPScannerUA-88] = 0.70
		return
	}
	hr := getRulesEngine().http()

	switch {
	case sc.HasFlag(hr.uaFlags.scannerTool):
		hb[Dim2xHTTPScannerUA-88] = 1.00
	case sc.HasFlag(hr.uaFlags.aiOrCLIAgent):
		hb[Dim2xHTTPScannerUA-88] = 0.76
	case sc.HasFlag(hr.uaFlags.sdkClient):
		hb[Dim2xHTTPScannerUA-88] = 0.18
	case sc.HasFlag(hr.uaFlags.mozilla5) && sc.HasFlag(hr.uaFlags.browserEngine):
		score := 0.55
		if hasAcceptLang {
			score += 0.25
		}
		if hasSecFetch || hdrCount >= 7 {
			score += 0.20
		}
		hb[Dim2xHTTPBrowserUA-88] = clamp01(score)
	}
}

func extractBodyParams2x(body, form, reqBase []byte, reqStr, contentType string, rawCT []byte, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (count, maxDepth int) {
	return extractProjectedBody(body, form, reqBase, reqStr, contentType, projectEntity(plans.RequestHead(), nil, declaredMedia(contentType)), rawCT, pb, sketch, limit)
}

func extractProjectedBody(body, form, reqBase []byte, reqStr, contentType string, media entityProjection, rawCT []byte, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (count, maxDepth int) {
	if len(body) == 0 {
		body = form
	}
	if len(body) == 0 {
		return 0, 0
	}
	if pb.regions != nil && pb.regions.screen {
		if mode := pb.regions.rpc; mode != 0 {
			return pb.screenRPC(body, mode, sketch), 2
		}
	} else if media.active(plans.EntityRPC) {
		pb.current.container = httpRPC
		if cnt, ok := dissectGRPCWebBody2x(body, contentType, pb, sketch, limit); ok {
			return cnt, 2
		}
	}
	parts := media.selected.PartLayout(pb.formHint, len(body))
	if parts != plans.NoParts {
		pb.admitBulkBody(len(body), false)
		pb.current.container = httpMultipart
		if parts == plans.EmbeddedParts {
			pb.current.container = httpEmbeddedParts
		}
		if cnt, ok := dissectMultipartBody2x(body, rawCT, pb, sketch, limit); ok {
			if parts == plans.EnvelopeParts && pb.regions != nil && pb.regions.screen && containsMIMEFoldASCII(body, "content-disposition: form-data;") {
				if mp := multipartDuplicateAuthorityProof(body); mp.family != "" {
					pb.wireIntegrity.recordFallback(wireAlertHPP, -1)
				}
			}
			return cnt, 2
		}
	}
	if media.active(plans.EntityGraphQL) {
		pb.admitBulkBody(len(body), false)
		pb.current.container = httpOpaque
		pb.addWholeValue(LocBody, "_body", pb.fieldString(body), body)
		extra := pb.dissectGraphQLDocument(body, false, max(0, limit-1))
		return 1 + extra, 2
	}
	isJSON := body[0] == '{' || body[0] == '['
	jsonType := media.active(plans.EntityJSON)
	var records jsonFormat
	if pb.regions != nil && pb.regions.screen {
		jsonType = media.active(plans.EntityContainer)
		if media.has(plans.CTLines) {
			records = jsonLines
		}
		if isJSON && jsonType && records == jsonSingle {
			records = pb.regions.framing.containerFormat(media.has(plans.CTPlainJSON))
		}
		if isJSON && !jsonType {
			isJSON = looksLikeJSONContainer(body)
			records = jsonInText
		}
		if jsonType && !isJSON && pb.stats.Issues&HTTPContentCoding != 0 && bytes.IndexByte(body[:min(128, len(body))], 0) >= 0 {
			// A failed content decoder may leave opaque binary bytes.
			// Preserve them as one region. Punctuation in compressed
			// data doesn't establish JSON field boundaries.
			pb.stats.mark(HTTPJSONFraming)
			pb.current.container, pb.current.broken = httpOpaque, true
			pb.addWholeValue(LocBody, "_body", pb.fieldString(body), body)
			return 1, 1
		}
	}
	formType := media.active(plans.EntityForm)
	pb.current.conflict = (isJSON && formType) || (jsonType && !isJSON && bytes.IndexByte(body, '=') >= 0)
	if isJSON || jsonType {
		pb.admitBulkBody(len(body), true)
		if r := pb.regions; r != nil && r.screen {
			// Classify the actual document. An enabled extension need not
			// have been used. Revoke RPC eligibility on the first extended
			// token or additional root while scanning the body.
			r.jsonRoot = jsonType && media.has(plans.CTPlainJSON)
		}
		return scanJSONLeaves2x(body, reqBase, reqStr, pb, sketch, limit, records)
	}
	rawGzipBinary := ((len(body) >= 4 && body[0] == 0x1f && body[1] == 0x8b && body[2] == 0x08) ||
		(len(body) >= 5 && body[0] == 0x1f && body[1] == 0xc2 && body[2] == 0x8b && body[3] == 0x08)) &&
		bytes.IndexByte(body[:min(128, len(body))], 0) >= 0
	if !rawGzipBinary && (formType || (bytes.IndexByte(body, '=') >= 0 && bytes.IndexAny(body, "<>\n") < 0)) {
		pb.admitBulkBody(len(form), true)
		pb.current.container = httpForm
		fStart := len(pb.slots)
		textQuery := !formType && len(form) == len(body) && len(body) > 0 && body[0] == '?' && &form[0] == &body[0] && plainTextDocument(contentType)
		var record assignmentRecord
		cnt := extractPairs(form, reqBase, reqStr, LocBody, pb, limit, textQuery, &record)
		if pb.regions != nil && pb.regions.screen {
			// Preserve the original inferred form result. Only a single
			// unchanged pair can also be the exact declared text record.
			if !formType && cnt == 1 && pb.views != nil && !pb.stats.Incomplete && len(pb.slots) == fStart+1 &&
				len(pb.rawSlices[fStart]) == len(body) && &pb.rawSlices[fStart][0] == &body[0] && plainTextDocument(contentType) {
				m := &pb.views.fields[fStart]
				m.textPair = m.component == httpPair && !m.formPlus
			}
			before := len(pb.slots)
			pb.emitHPPJoinedViews(LocBody, fStart)
			cnt += len(pb.slots) - before
			pb.wireIntegrity.observeProjectedParameters(form, fStart, LocBody, &record)
			if !formType && len(pb.slots) > fStart && pb.regions.members.proof.family == "" && len(body) <= maxProofBytes {
				if p := serverScriptProof(body); p.family != "" {
					pb.regions.members = memberObservation{proof: p, slot: fStart}
				} else if p := uploadConfigProof(body); p.family != "" {
					pb.regions.members = memberObservation{proof: p, slot: fStart}
				}
			}
		}
		return cnt, 1
	}
	pb.current.container = httpOpaque
	// Only complete, explicitly typed bodies can be a single text
	// field. Never assign this role to a sniffed or nested document.
	whole := !pb.stats.Incomplete && (pb.regions != nil && pb.regions.screen || len(body) <= 512)
	pb.current.markdown = whole && media.has(plans.CTMarkdown)
	pb.current.plainText = whole && plainTextDocument(contentType)
	if pb.regions != nil && pb.regions.screen {
		pb.admitBulkBody(len(body), false)
		// The screen borrows the same bytes submitted to the scanner.
		// The 512-byte display cap on owned legacy values must not make
		// a fully scanned opaque field appear to be truncated.
		pb.addWholeValue(LocBody, "_body", pb.fieldString(body), body)
		if plainTextDocument(contentType) && pb.regions.members.proof.family == "" {
			tb := trimScalar(body)
			if len(tb) >= 8 && len(tb) <= maxProofBytes && tb[0] == '{' {
				jp := structuredArgument(tb)
				if jp.family == "" {
					jp = jsonParserDifferential(tb, true)
				}
				if jp.family != "" {
					pb.regions.members = memberObservation{proof: jp, slot: len(pb.slots) - 1}
				}
			}
		}
	} else {
		pb.addPrefixValue(LocBody, "_body", reqSliceString(reqBase, reqStr, body[:minInt(len(body), 512)]), body)
	}
	pb.current.markdown, pb.current.plainText = false, false
	extraXML := 0
	if (pb.regions != nil && pb.regions.screen || media.has(plans.CTRawXML)) &&
		(media.has(plans.CTRawXML) || bytes.HasPrefix(body, []byte("<?xml")) || bytes.HasPrefix(body, []byte("<!DOCTYPE")) || bytes.HasPrefix(body, []byte("<soap"))) {
		extraXML = pb.inspectXMLAndSOAPSupplementary(body, max(0, limit-1))
	}
	depth := bytes.Count(body[:minInt(len(body), 1024)], []byte("<")) / 2
	if depth > 6 {
		depth = 6
	}
	return 1 + extraXML, depth
}

func scanJSONLeaves2x(b, reqBase []byte, reqStr string, pb *httpParamBatch, sketch *httpTokenSketch, limit int, records jsonFormat) (count, maxDepth int) {
	// Multipart and RPC frames can carry their own JSON buffer.
	if pb.regions != nil && reqBase == nil {
		reqBase, reqStr = b, pb.fieldString(b)
	}
	outer := pb.current
	pb.current.container = httpJSON
	slotStart, overflowStart := len(pb.slots), len(pb.overflow)
	pb.jsonTypes = pb.jsonTypes[:0]
	var local [inlineJSONDepth]jsonScope
	stack := local[:]
	jsonLDKnown, jsonLD := pb.jsonLDKnown, pb.jsonLD
	if outer.container == httpMultipart || outer.container == httpRPC {
		jsonLDKnown = false
		// Offsets start over in each frame. Two documents containing
		// any admitted fields necessarily have distinct first slots.
		if pb.regions != nil && pb.regions.business != nil {
			pb.current.envelope = outer.container
			pb.current.document = uint32(min(uint64(slotStart), uint64(math.MaxUint32)))
		}
	}
	strict := pb.regions != nil && pb.regions.screen
	var grammar jsonGrammar
	var members memberReader
	var scalarNames scalarMemberNames
	var bindings jsonMemberBindings
	var descriptor messageDescriptor
	var keys int
	plainKeys := true
	bindScalars := strict && pb.views != nil && outer.container == httpOpaque && !outer.conflict && !outer.broken &&
		len(b) >= 8 && len(b) <= maxProofBytes && (pb.regions.jsonRoot && records == jsonSingle ||
		records == jsonInText && plainTextDocument(pb.regions.declaredCT))
	bindMembers := strict && pb.views != nil && !outer.conflict && !outer.broken &&
		len(b) >= 8 && len(b) <= maxProofBytes && (pb.regions.jsonRoot && outer.container == httpOpaque && records == jsonSingle ||
		pb.regions.memberPart && outer.container == httpMultipart && (records == jsonSingle || records == jsonInText))
	history := jsonHistory{active: strict && pb.views != nil && outer.container == httpOpaque && !outer.conflict && (records == jsonInText || records == jsonLines) && len(b) > 0 && b[0] == '{'}
	// Only a single, explicitly framed root can assign an RPC role.
	// The method and version may follow params on the wire.
	rpc := jsonRPCShape{active: strict && pb.regions.positions && pb.regions.jsonRoot && outer.container == httpOpaque && !outer.conflict && len(b) > 0 && b[0] == '{'}
	// Binding must be identical with and without wire tracing. Media
	// type is checked by the consumer of the input role.
	chat := jsonMessages{active: strict && pb.views != nil && outer.container == httpOpaque && !outer.conflict}

	cursor := &pb.jsonCursor
	cursor.UseBatchBuf(&pb.jsonBatchBuf)
	plan := jsonBodyPlan(pb.regions, records)
	plan.ReadInto(b, outer.parent, cursor)
	cursor.ProbeContainers = strict
	extensions := records & (jsonSingleQuotes | jsonBareKeys)
	records &^= extensions
	// A possible network report must have one nonempty entries array.
	// Validate delimiters as the normal leaf scanner advances. This
	// stricter check never changes extraction for other consumers.
	report := pb.regions != nil && pb.regions.screen && len(b) <= 16<<10
	var entries, policy bool
	var last byte
	var lastKeyBytes []byte
	var lastKeyStr string
	hasLastKeyStr := false
	added := 0
	var maxKeyLen int
	var multiRoot, schemaOrDiffCue bool
	needQuotedScan := records != jsonSingle || extensions != 0
	resolveLastKey := func(fallback string) string {
		if len(lastKeyBytes) == 0 {
			return fallback
		}
		if !hasLastKeyStr {
			lastKeyStr = reqSliceString(reqBase, reqStr, lastKeyBytes)
			hasLastKeyStr = true
		}
		return lastKeyStr
	}

	// The cursor owns the grammar, error recovery, name inheritance and
	// raw offsets. This stack holds only application projections.
	var event ragel.JSONEvent
	var tupleHead []byte
	var afterComma, prefix bool
	for cursor.Next(&event) {
		c, i, depth := event.First, event.Start, event.Depth
		var incomplete bool
		grammar.bad, incomplete = cursor.Faults()
		var pendingKey []byte
		if span := event.Member; span.Start != 0 {
			pendingKey = b[span.Start:span.End]
		}
		if event.RecordBreak {
			multiRoot, report = true, false
			if records == jsonContainers {
				pb.stats.JSONRecordBreaks++
				rpc.active = false
				if chat.active {
					pb.regions.ambiguousPrompt = true
				}
				pb.current = outer
				pb.current.container = httpJSON
				grammar = jsonGrammar{}
			} else {
				bindScalars, bindMembers = false, false
			}
		}
		// Keep at most the immediately preceding string span. A following
		// comma and opening event commit the tuple without peeking ahead
		// through whitespace or re-reading the next delimiter.
		if tupleHead != nil {
			if !afterComma && event.Kind == ragel.JSONComma {
				afterComma = true
			} else {
				if afterComma && event.Kind == ragel.JSONOpen && added < limit && isLikelyJavaGadgetFQCN(tupleHead) {
					strBytes := tupleHead
					tuple := pb.decodeSpace(len(strBytes) + 8)
					tuple = append(tuple, `["`...)
					tuple = append(tuple, strBytes...)
					tuple = append(tuple, `",{}`...)
					pb.addWholeValue(LocBody, "jackson@type", pb.fieldString(tuple), tuple)
					added++
					count++
				}
				tupleHead, afterComma = nil, false
			}
		}
		// Preserve the legacy display label even for an unfinished
		// token. Only Member confers ownership or a field binding.
		if event.RecordBreak || strict && (event.Kind == ragel.JSONOpen && c == '[' && depth < screenJSONDepth ||
			event.Kind == ragel.JSONComma && event.Array) {
			lastKeyBytes = b[event.Name.Start:event.Name.End]
			hasLastKeyStr = false
		}
		switch event.Kind {
		case ragel.JSONText:
			history.active = false
			plain := b[event.Start:event.End]
			pb.current.container = httpOpaque
			pb.addWholeValue(LocBody, "_text", pb.fieldString(plain), plain)
			pb.current.container = httpJSON
			count++
			added++
		case ragel.JSONOpen:
			if strict {
				if depth == inlineJSONDepth && len(stack) == inlineJSONDepth {
					stack = append(stack, make([]jsonScope, screenJSONDepth-inlineJSONDepth)...)
				}
				if history.active {
					history.member(depth, pendingKey, c, nil, len(pb.slots))
				}
				if rpc.active && depth == 1 {
					rpc.member(pendingKey, c, nil)
				}
			}
			if report {
				switch depth {
				case 0:
					report = last == 0 && c == '{'
				case 1:
					policy = !entries && c == '{' && last == ':' && string(pendingKey) == "csp-report"
					report = policy || !entries && c == '[' && last == ':' && string(pendingKey) == "entries"
					entries = true
				case 2:
					report = !policy && c == '{' && (last == '[' || last == ',')
				case 3:
					report = c == '{' && last == ':' && string(pendingKey) == "failure_data"
				default:
					report = false
				}
				last = c
			}
			if depth < len(stack) {
				scope := &stack[depth]
				if bindMembers {
					bindMembers = depth+1 < len(members.stack) && !grammar.bad
					if bindMembers {
						members.open(depth, c)
						descriptor.open(depth, c)
					}
				}
				*scope = jsonScope{delimiter: c, offset: i, typeStart: len(pb.jsonTypes)}
				if pb.views != nil {
					if chat.active && depth > 0 && depth < 5 {
						chat.enter(scope, &stack[depth-1], depth, pendingKey, len(pb.slots))
					}
					if strict && pb.regions.business != nil && c == '{' && string(pendingKey) == "variables" {
						if v := pb.regions.business; v.n > 0 && !v.limited {
							scope.binding = uint8(v.n)
							set := &v.sets[v.n-1]
							set.object, set.first = i+1, len(pb.slots)
						}
					}
					// A network report has exactly one array at depth two.
					// Number its objects before any lane can finish out of
					// order. The report grammar checks the complete shape.
					if depth == 2 && c == '{' {
						pb.current.reportEntry++
					}

					scope.parent = event.Path
					pb.current.parent = scope.parent
					pb.current.scope = i + 1
				}
			} else if strict {
				pb.stats.mark(HTTPJSONDepthLimit)
			}
			bindings.name = nil
			pb.current.depth = depth + 1
		case ragel.JSONClose:
			if strict {
				if bindMembers && !grammar.bad && depth > 0 {
					members.closeAt(depth, b)
					descriptor.close(depth)
				}
				if history.active {
					history.close(depth, pb)
				}
				if chat.active && (depth == 3 || depth == 5) && !grammar.bad {
					chat.finish(&stack[depth-1], pb)
				}
				if depth > 0 && depth <= len(stack) && !grammar.bad && (stack[depth-1].linkedKeys != 0 || depth == 1) {
					stack[depth-1].finishMetadata(pb, depth == 1)
				}
			}
			if report {
				report = last == 'v'
			}
			if depth > 0 {
				depth--
				if depth > 0 && depth <= len(stack) {
					pb.current.parent = stack[depth-1].parent
					pb.current.scope = stack[depth-1].offset + 1
				} else {
					pb.current.parent = outer.parent
					pb.current.scope = outer.scope
				}
			}
			pb.current.depth = depth
		case ragel.JSONColon:
			if report {
				report = last == 'k'
				last = ':'
			}

			cursor.ProbeNext = report && (depth == 3 && string(pendingKey) == "url" ||
				policy && depth == 2 && string(pendingKey) == "original-policy")
		case ragel.JSONComma:
			if report {
				report = depth > 0 && last == 'v'
				last = ','
			}

		case ragel.JSONPrefix:
			var entry *httpFieldMeta
			if report && last == ':' && (depth == 3 && string(pendingKey) == "url" ||
				policy && depth == 2 && string(pendingKey) == "original-policy") {
				entry = &pb.current
			}
			grammar.nextPrefix(cursor, b, event.End, entry, policy)
			prefix = true
		case ragel.JSONKey, ragel.JSONStringValue:
			f := cursor.Text()
			quotedToken := c == '"'
			start := event.Start
			if quotedToken || c == '\'' {
				start++
			}
			strBytes := b[start:f.End]
			i = event.End
			if !quotedToken {
				grammar = jsonGrammar{bad: grammar.bad}
				if c == '\'' {
					pb.stats.JSONSingleQuoted++
				} else {
					pb.stats.JSONBareKeys++
				}
				rpc.active = false
				if chat.active {
					pb.regions.ambiguousPrompt = true
				}
				report = false
			} else if strict {
				// A delegated prefix need not follow the outer quote grammar.
				needQuotedScan = needQuotedScan || f.Start != start || shallowJSONEnds.Possible(strBytes)
				if !prefix {
					grammar.quotedRecord, grammar.linkedTypes, grammar.letterEscapes = false, 0, 0
				}
				var scalar []byte
				if f.Escaped && bindScalars && event.Kind == ragel.JSONStringValue && event.Scope >= 0 && !event.Array {
					scalar = cursor.Decoded()
				}
				grammar.projectString(f, f.Start == start, pb.regions.jsonBoundariesOnly, scalar)
			}
			prefix = false
			if report {
				pb.current.literal = false
				if event.Kind == ragel.JSONKey {
					report = (last == '{' || last == ',') && len(strBytes) > 0 && (depth == 2) == policy
					last = 'k'
				} else {
					report = last == ':'
					last = 'v'
				}
			}
			if event.Kind == ragel.JSONKey {
				var view ragel.JSONKeyView
				var decoded []byte
				if f.Escaped {
					decoded = cursor.Decoded()
				}
				if f.Escaped || pb.regions == nil {
					view = cursor.KeyView()
				}
				// Preserve the raw display and binding of an opaque quoted
				// record used as a name. Other escapes still require the
				// canonical key. Neither spelling changes the raw route.
				if strict && view.QuoteEscapesOnly && quotedRecordStart(strBytes) {
					grammar.keyEscape = false
					view.Changed = false
				}
				if strict {
					keys++
					plainKeys = plainKeys && !grammar.keyEscape && quotedToken
					if len(strBytes) > maxKeyLen {
						maxKeyLen = len(strBytes)
					}
					if (keys == 1 && len(strBytes) >= 6 && strBytes[0] >= 0x80) ||
						(len(strBytes) >= 3 && (strBytes[0] == '$' || ((strBytes[len(strBytes)-1]|32) == 'f' && (strBytes[len(strBytes)-2]|32) == 'o'))) {
						schemaOrDiffCue = true
					}
					if bindMembers && !grammar.bad && !incomplete && depth > 0 && quotedToken && i >= len(strBytes)+2 {
						members.projectedName(depth, strBytes, decoded, start, f.Escaped)
						descriptor.name(depth, strBytes)
						scalarNames.key(strBytes, grammar.keyEscape, len(pb.slots))
					}
					if r := pb.regions; r.timingHost != nil {
						if grammar.keyEscape {
							r.timingHost = nil
						} else if httpEqualFold(strBytes, "cp.RT") {
							if r.timingSeen || depth != 2 || stack[0].delimiter != '{' || stack[1].delimiter != '{' {
								r.timingHost = nil
							}
							r.timingSeen = true
						}
					}
					if history.active && grammar.keyEscape {
						history.active = false
					}
					if chat.active && (depth == 1 || depth == 3 || depth == 5) {
						chat.key(&stack[depth-1], depth, strBytes, pb.regions)
					}
					if pb.regions.business != nil && depth > 0 && depth <= len(stack) {
						pb.regions.business.key(&stack[depth-1], strBytes, &pb.current)
					}
					if depth > 0 && depth <= len(stack) && len(strBytes) > 0 && strBytes[0] == '@' {
						stack[depth-1].metadataKey(strBytes)
					}
				}

				lastKeyBytes = strBytes
				hasLastKeyStr = false
				keyForCheck := strBytes
				var unescKey, canonicalKey []byte
				var alias string
				if f.Escaped && view.Changed {
					// Retain only the key that needs a lifetime beyond this event.
					// An invalid or clipped projection never establishes identity.
					unescKey = pb.allocScratch(len(decoded))
					copy(unescKey, decoded)
					if view.Active && f.Closed && f.Start == start && f.Status&(ragel.Invalid|ragel.Overflow) == 0 {
						canonicalKey = unescKey
						// Only transformed keys can consume the alternate spelling.
						spelling := cursor.Spelling()
						if bindScalars {
							p := jsonKeyProjection{projected: true, facts: f, spelling: spelling}
							bindings.projectedKey(&p)
						}
						alias = spelling.Exact
					}
					if alias != "" {
						pb.stats.GhostBits |= HTTPGhostBitsBCELDeser
						unescKey = pb.allocScratch(len(alias))
						copy(unescKey, alias)
					}
					if len(unescKey) > 0 {
						keyForCheck = unescKey
					}
				}
				if bindScalars && quotedToken && !grammar.bad && !incomplete {
					bindings.key(strBytes, canonicalKey, &grammar)
				}
				// The literal backslash is in the declared special alphabet.
				// If no escape fit the projection, the raw spelling is retained.
				rawEscape := f.Escaped && !view.Changed
				suspicious := alias != "" || rawEscape || f.Name.Contains || f.Name.Exact
				identifier := strict && !suspicious && httpNameShape(f.Name.Shape).identifier(len(keyForCheck))
				if pb.regions == nil {
					if view.HashKnown && !rawEscape && alias == "" {
						sketch.recordHash(view.FoldedHash)
					} else {
						sketch.addPrefixLowerBytes("JK:", keyForCheck)
					}
				}
				if identifier {
					kName := resolveLastKey("")
					if len(unescKey) > 0 {
						kName = pb.fieldString(unescKey)
					}
					pb.addIdentifier(LocBody, kName)
					added++
				} else if suspicious {
					if added >= limit && len(keyForCheck) > httpOverflowBytes {
						pb.reserveOverflow(LocBody, len(keyForCheck), keyForCheck)
						continue
					}
					keyStr := resolveLastKey("")
					if len(unescKey) > 0 {
						keyStr = pb.fieldString(unescKey)
					}
					if !strict && keyStr == "@type" {
						// In JSON-LD (@context + schema.org/w3.org), "@type":"Product"/"WebSite" is benign;
						// only emit "@type": as a standalone gadget cue when it is not a JSON-LD object
						// or when the value itself looks like a class/gadget path (handled on value visit).
						if !jsonLDKnown {
							jsonLDKnown = true
							jsonLD = bytes.Contains(b, []byte("\"@context\"")) && (containsMIMEFoldASCII(b, "schema.org") || containsMIMEFoldASCII(b, "w3.org/ns/"))
						}
						if jsonLD {
							continue
						}
					}
					keyExpr := pb.jsonKeyExpression(keyStr)
					if added < limit {
						pb.current.component = httpNameOnly
						pb.current.layoutEscapes = grammar.layoutEscapes
						pb.addString(LocBody, keyStr, keyExpr, keyExpr)
						pb.current.layoutEscapes = 0
						pb.current.component = httpValueOnly
						added++
					} else {
						raw := []byte(keyExpr)
						if pb.reserveOverflow(LocBody, len(keyStr)+len(keyExpr), raw) {
							pb.addWholeOverflow(LocBody, keyStr, keyExpr, raw)
						}
					}
				}
			} else {
				if strict {
					if grammar.keyEscape || grammar.quotedRecord || !quotedToken {
						schemaOrDiffCue = true
					}
					if bindMembers && quotedToken && scalarNames.seen != 0 && len(pendingKey) > 0 {
						scalarNames.value(pendingKey, strBytes, len(pb.slots))
					}
					if history.active {
						history.member(depth, pendingKey, '"', strBytes, len(pb.slots))
					}
					if rpc.active && depth == 1 {
						rpc.member(pendingKey, '"', strBytes)
					}
					if depth > 0 && depth <= len(stack) && len(pendingKey) > 0 && pendingKey[0] == '@' && pb.views != nil {
						stack[depth-1].metadataValue(pb, pendingKey, strBytes)
					}
				}
				if pb.views != nil && event.Array {
					pb.current.scope = i + 1
				}
				count++
				if added < limit {
					k := resolveLastKey("json_item")
					if strict && !grammar.bad && grammar.dotQuote && pb.regions != nil && pb.regions.screen && len(strBytes) <= 1024 {
						pb.current.dotQuote, pb.regions.dotQuote = true, true
					}
					pb.current.escapedLetters = strict && !grammar.bad && grammar.letterEscapes >= 5
					pb.current.quotedRecord = strict && !grammar.bad && grammar.quotedRecord
					pb.current.linkedTypes = grammar.linkedTypes
					pb.current.layoutEscapes = grammar.layoutEscapes
					if strict && !grammar.bad {
						pb.current.observed = grammar.observed
					}
					slot := len(pb.slots)
					pb.addWholeValue(LocBody, k, reqSliceString(reqBase, reqStr, strBytes), strBytes)
					if bindScalars && quotedToken && event.Scope >= 0 && !event.Array && len(pb.slots) == slot+1 {
						bindings.scalar(event.Scope, &grammar, strBytes, true, slot)
					}
					if bindMembers && !grammar.bad && !incomplete && depth > 0 {
						bindMembers = len(pb.slots) == slot+1 && quotedToken && i >= len(strBytes)+2
						if bindMembers {
							spelling := textUnobserved
							if f.Start == start && f.Closed {
								spelling = textPlain
								if f.Escaped {
									spelling = textEscaped
								}
							}
							members.valueWithText(depth, b, event.Start, event.End, true, slot, spelling)
							descriptor.scalar(depth, descriptorValue{text: strBytes, quoted: true}, slot+1)
						}
					}
					pb.current.observed = 0
					pb.current.dotQuote = false
					pb.current.layoutEscapes = 0
					pb.current.escapedLetters = false
					pb.current.quotedRecord = false
					pb.current.linkedTypes = 0
					pb.current.querySeparator = false
					pb.current.versionEscapes = 0
					pb.current.policyList = false
					added++

					if strict && pb.regions.business == nil && event.Array && added < limit {
						tupleHead = strBytes
					}
					if strict && (pb.regions == nil || pb.regions.business == nil) && k == "query" && depth <= 2 && added < limit && looksLikeGraphQLQuery(strBytes) {
						gqlAdded := pb.dissectGraphQLDocument(strBytes, true, limit-added)
						added += gqlAdded
						count += gqlAdded
					}
				} else if pb.reserveOverflow(LocBody, len(lastKeyBytes)+len(strBytes), strBytes) {
					pb.addWholeOverflow(LocBody, resolveLastKey("json_item"), reqSliceString(reqBase, reqStr, strBytes), strBytes)
				}
			}
		case ragel.JSONScalarValue:
			start := event.Start
			i = event.End
			if strict {
				grammar.decimal = cursor.Scalar()
				grammar.realNumber = grammar.decimal.Real
				if grammar.realNumber && i-start >= 5 {
					schemaOrDiffCue = true
				}
			}
			litBytes := b[start:i]
			// Null is not emitted as a value slot. It still prevents
			// certifying a homogeneous data filter.
			if bindMembers && c == 'n' {
				members.search.phase = searchInvalid
				descriptor.scalar(depth, descriptorValue{}, 0)
			}
			if history.active {
				history.member(depth, pendingKey, c, litBytes, len(pb.slots))
			}
			if rpc.active && depth == 1 {
				rpc.member(pendingKey, c, litBytes)
			}
			if report {
				report = last == ':' && c != 'n'
				pb.current.literal = true
				last = 'v'
			}
			if pb.views != nil && event.Array {
				pb.current.scope = start + 1
			}
			count++
			if !(len(litBytes) == 4 && litBytes[0] == 'n' && litBytes[1] == 'u' && litBytes[2] == 'l' && litBytes[3] == 'l') {
				if added < limit {
					if pb.regions != nil && pb.regions.business != nil {
						pb.current.businessScalar = c
						if grammar.realNumber {
							pb.current.businessScalar = '.'
						}
					}
					slot := len(pb.slots)
					pb.addWholeValue(LocBody, resolveLastKey("json_scalar"), reqSliceString(reqBase, reqStr, litBytes), litBytes)
					if bindScalars && event.Scope >= 0 && !event.Array && len(pb.slots) == slot+1 {
						bindings.scalar(event.Scope, &grammar, litBytes, false, slot)
					}
					if bindMembers && !grammar.bad && !incomplete && depth > 0 {
						bindMembers = len(pb.slots) == slot+1 && i > start
						if bindMembers {
							members.valueAt(depth, b, start, i, false, slot)
							descriptor.scalar(depth, grammar.descriptorNumber(c), slot+1)
						}
					}
					pb.current.businessScalar = 0
					added++
				} else if pb.reserveOverflow(LocBody, len(lastKeyBytes)+len(litBytes), litBytes) {
					pb.addWholeOverflow(LocBody, resolveLastKey("json_scalar"), reqSliceString(reqBase, reqStr, litBytes), litBytes)
				}
			}

		case ragel.JSONFragment:
			report = false
			fragment := b[event.Start:event.End]
			broken := pb.current.broken
			pb.current.broken = true
			pb.addWholeValue(LocBody, "_json_fragment", pb.fieldString(fragment), fragment)
			pb.current.broken = broken
			added++
		}
	}
	summary := cursor.Summary()
	maxDepth = summary.MaxDepth
	incomplete := summary.Broken || summary.Dropped != 0
	grammar.bad = summary.SyntaxError
	if summary.Dropped != 0 {
		pb.stats.mark(HTTPFieldLimit)
	}
	if strict && grammar.bad {
		pb.stats.mark(HTTPJSONFraming)
		report = false
	} else if rpc.complete() && summary.Complete && !incomplete {
		pb.regions.jsonRPC = true
	}
	if bindScalars {
		bindings.finish()
	}
	if bindScalars && bindings.replacement > 0 && summary.Complete && !incomplete && len(pb.overflow) == overflowStart && extensions == 0 {
		pb.regions.memberReplacement, pb.regions.memberDecoded = bindings.replacement, bindings.decoded
		pb.regions.memberVisual = bindings.visual
	}
	completeMembers := bindMembers && summary.Complete && !incomplete && len(pb.overflow) == overflowStart
	// Nulls and empty collections may produce no slot. A complete
	// scalar object requires one visible value for every member.
	if completeMembers && extensions == 0 && records == jsonSingle && outer.container == httpOpaque && pb.regions.jsonRoot {
		pb.regions.flatObject = plainKeys && maxDepth == 1 && keys > 0 && keys == len(pb.slots)-slotStart
		if j := descriptor.conflict(); plainKeys && j > slotStart && j <= len(pb.slots) {
			pb.regions.descriptorWitness = j
		}
	}
	if completeMembers && members.proof.family != "" && members.slot >= slotStart && members.slot < len(pb.slots) &&
		pb.regions.members.proof.family == "" {
		pb.regions.members = members.memberObservation
	}
	shallow := strict && summary.Complete && !incomplete && extensions == 0 && !multiRoot && maxDepth < 12 && maxKeyLen < 1024
	cleanStrictSingleRoot := shallow && plainKeys && !schemaOrDiffCue
	if !cleanStrictSingleRoot && (strict || records == jsonInText && pb.regions != nil && pb.regions.memberPart) &&
		pb.stats.Issues&HTTPJSONDepthLimit == 0 && pb.regions.members.proof.family == "" &&
		(outer.container != httpMultipart || pb.regions != nil && pb.regions.memberPart) {
		// The complete container already bounds the peak and first key.
		// The independent differential still consumes its own observations.
		var jp scalarProof
		if !shallow || needQuotedScan {
			jp = jsonLargeStructuralProof(b)
		}
		if jp.family == "" && strict {
			jp = jsonContainerDifferential(b, cursor.CloseMismatch())
		}
		// A complete single-root member stream already evaluated each
		// scalar and close event. A private record is only applicable
		// when that projection could not be committed.
		boundRecord := completeMembers && !multiRoot && extensions == 0 && members.proof.family == ""
		if jp.family == "" && !boundRecord && records == jsonInText && pb.regions != nil && pb.regions.memberPart {
			jp = structuredArgument(b)
		}
		if jp.family != "" {
			if len(pb.slots) <= slotStart {
				pb.addPrefixValue(LocBody, "_json", pb.fieldString(b[:minInt(len(b), 512)]), b)
			}
			if slotStart < len(pb.slots) {
				pb.regions.members = memberObservation{proof: jp, slot: slotStart}
			}
		}
	}
	if completeMembers && members.proof.family == "" && extensions == 0 {
		scalarNames.bind(pb)
	}
	// A synthetic operator name and its literal value are a single
	// member. Only a complete data-filter grammar can establish the
	// identifier role. Keep inspecting every real value independently.
	if completeMembers && members.search.closed() && members.proof.family == "" && extensions == 0 &&
		len(pb.views.fields) >= len(pb.slots) {
		for i := slotStart; i < len(pb.slots); i++ {
			m := &pb.views.fields[i]
			if m.component == httpNameOnly && !m.broken && !m.conflict {
				m.identifier = true
				pb.regions.inlineName = true
			}
		}
	}
	if history.active && history.root == 3 && history.lists&historyTransaction != 0 && history.lists&(historySpan|historyCrumb) != 0 && summary.Complete && !incomplete {
		pb.regions.historyReport = true
	}
	if report && entries {
		if policy {
			pb.regions.policyFramed = true
		} else {
			pb.regions.reportFramed = true
		}
	}
	if incomplete {
		pb.stats.mark(HTTPJSONFraming)
		if pb.views != nil {
			for i := slotStart; i < len(pb.slots); i++ {
				pb.views.fields[i].broken = true
			}
			for i := overflowStart; i < len(pb.overflow); i++ {
				pb.overflow[i].meta.broken = true
			}
		}
	}
	// The batch can outlive this document, including in the shared pool.
	// Drop the borrowed input without clearing the inline frame array.
	plan.ReadInto(nil, 0, cursor)
	pb.current = outer
	return count, maxDepth
}

// readJSONStringBytes locates the closing quote of a JSON string starting at b[startQuote] == '"'
// and returns the zero-copy raw interior slice b[startQuote+1 : endQuote] without allocating.
func readJSONStringBytes(b []byte, startQuote int) ([]byte, int) {
	start := startQuote + 1
	var token ragel.JSONString
	jsonText.BoundariesInto(b[start:], nil, &token)
	end := start + token.End
	if token.Closed {
		return b[start:end], end + 1
	}
	return b[start:end], end
}

func (w *assignmentPool) aggregate(params []ParamSlot, hb *[40]float32) [88]float32 {
	var maxAtk float32
	anomalous := 0
	bestIdx := 0
	bestRisk := float32(-1)

	for idx := range params {
		src := w.get(w.direct, idx, &params[idx].Vec2x)
		v2 := *src
		applyBoundedSuppressionSlice(v2[:88], src[:88], 88)
		pv := &v2
		pAtk := maxParamSlotAttack(&v2)
		var maxSupp float32
		if pv[DimPrimPromptInj] < 0.45 {
			for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
				if src[d] > maxSupp {
					maxSupp = src[d]
				}
			}
		}
		effAtk := pAtk
		if maxSupp >= 0.60 {
			effAtk = pAtk * (1.0 - 0.72*maxSupp)
		}
		if effAtk > maxAtk {
			maxAtk = effAtk
		}
		clean := pv[DimNumericPurity] > 0.8 || pv[DimAlphaIdentPurity] > 0.8 || pv[DimHashLike] > 0.85 || maxSupp >= 0.65
		if !clean && (effAtk > 0.25 || pv[DimQuoteImbalance] > 0.4 || pv[DimSymbolRichness] > 0.25) {
			anomalous++
		}
		// Discount prose/minified-JS/source-code/article/clean-struct suppressed fields when picking highest-risk parameter
		supp := maxSupp * 0.75
		risk := effAtk*2.0 + pv[DimQuoteImbalance]*0.5 + pv[DimBracketNesting]*0.4 + pv[DimSymbolRichness]*0.4 - supp
		if risk > bestRisk {
			bestRisk = risk
			bestIdx = idx
		}
	}

	hb[Dim2xHTTPMaxParamAtk-88] = maxAtk
	hb[Dim2xHTTPAnomParamRat-88] = clamp01(float64(anomalous) / float64(len(params)))

	var agg [88]float32
	copy(agg[:], w.get(w.direct, bestIdx, &params[bestIdx].Vec2x)[:88])
	for idx := range params {
		src := w.get(w.direct, idx, &params[idx].Vec2x)
		var pSupp float32
		if src[DimPrimPromptInj] < 0.45 {
			for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
				if src[d] > pSupp {
					pSupp = src[d]
				}
			}
		}
		if pSupp >= 0.65 && src[Dim2xSubURLAuthorityRisk] < 0.75 && src[Dim2xSubOpenRedirect] < 0.75 {
			continue
		}
		for d := 16; d < 40; d++ {
			if src[d] > agg[d] {
				agg[d] = src[d]
			}
		}
		for d := 64; d < 76; d++ {
			if src[d] > agg[d] {
				agg[d] = src[d]
			}
		}
		for d := Dim2xMultiPrimConfirm; d <= Dim2xSubURLAuthorityRisk; d++ {
			if src[d] > agg[d] {
				agg[d] = src[d]
			}
		}
	}
	return agg
}

func (f *httpFlowScratch) analyzeResponseBody2x(body []byte, respCT string, hb *[40]float32, sketch *httpTokenSketch) {
	f.analyzeProjectedResponse(body, projectEntity(plans.ResponseHead(), nil, declaredMedia(respCT)), hb, sketch)
}

func (f *httpFlowScratch) analyzeProjectedResponse(body []byte, media entityProjection, hb *[40]float32, sketch *httpTokenSketch) {
	if len(body) == 0 {
		return
	}
	hr := getRulesEngine().http()
	var keys [plans.ResponseKeyBudget]ragel.ResponseKey
	declared := media.selected.ResponseClasses()
	facts := f.response.scanResponse(hr.respProg, body, declared, keys[:], &f.batch.stats)
	if facts.TrimStart == facts.TrimEnd {
		return
	}
	sc := f.response.scratch
	htmlEnd := int(sc.Reg(hr.firstHTML))
	classes := declared | facts.Classes
	if classes&plans.ResponseHTMLClass != 0 ||
		htmlEnd > 0 && htmlEnd <= min(facts.TrimEnd, facts.TrimStart+plans.ResponseHeadBytes) {
		hb[Dim2xHTTPRespIsHTML-88] = 1
		sketch.addStr("RT:html")
	} else if classes&plans.ResponseJSONClass != 0 {
		hb[Dim2xHTTPRespIsJSON-88] = 1
		sketch.addStr("RT:json")
		for _, key := range keys[:facts.Keys] {
			sketch.recordHash(key.Hash)
		}
	}

	// Bulk record dump / CSV / SQL dump signature
	dumpScore := float64(hb[Dim2xHTTPRespAmpDump-88])
	if media.active(plans.EntityDump) || sc.HasFlag(hr.insertInto) {
		dumpScore = math.Max(dumpScore, 0.92)
	}

	if facts.Lines >= 4 && facts.CommaLines >= 3 {
		dumpScore = math.Max(dumpScore, 0.88)
	}
	hb[Dim2xHTTPRespAmpDump-88] = clamp01(dumpScore)

	// These slots were produced by the same bounded response cursor.
	stackHits, secHits := int(sc.Slot(hr.respSlots[0])), int(sc.Slot(hr.respSlots[1]))
	dirHits, echoHits := int(sc.Slot(hr.respSlots[2])), int(sc.Slot(hr.respSlots[3]))
	if stackHits > 0 {
		hb[Dim2xHTTPLeakStackSQL-88] = clamp01(0.60 + 0.35*float64(stackHits))
	}
	if secHits > 0 {
		hb[Dim2xHTTPLeakSecret-88] = clamp01(0.60 + 0.35*float64(secHits))
	}
	if dirHits > 0 {
		hb[Dim2xHTTPLeakDirList-88] = clamp01(0.65 + 0.35*float64(dirHits))
	}
	colonLineBonus := 0.0
	if facts.Lines >= 4 && facts.ColonLines >= 3 {
		colonLineBonus = 0.45
	}
	hb[Dim2xHTTPEchoCmd-88] = clamp01(float64(echoHits)*0.55 + colonLineBonus)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
