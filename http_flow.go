package secvec

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

// Defer allocating the two large vectors per slot until field extraction
// and overflow selection establish the exact result size.
type httpParamRef struct {
	loc         ParamLocation
	name, value string
}

type httpParamBatch struct {
	identifiers []httpIdentifier
	jsonTypes   []int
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
	b.cookies = 0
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

func (b *httpParamBatch) replacePlusBytes(src []byte) []byte {
	dst := b.allocScratch(len(src))
	for i := 0; i < len(src); i++ {
		if src[i] == '+' {
			b.current.formPlus = true
			dst[i] = ' '
		} else {
			dst[i] = src[i]
		}
	}
	return dst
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

func (b *httpParamBatch) addBytes(loc ParamLocation, name, valStr string, embedRaw []byte) {
	if b.regions != nil {
		if b.skipRegion(loc, len(embedRaw)) {
			b.sweepOmittedSentinel(embedRaw)
			return
		}
		b.regions.used += len(embedRaw)
	}
	b.slots = append(b.slots, httpParamRef{loc, name, valStr})
	b.rawSlices = append(b.rawSlices, embedRaw)
	if b.views != nil {
		meta := b.current
		meta.truncated = meta.truncated || loc == LocBody && meta.container != httpForm && meta.container != httpJSON && len(embedRaw) > len(valStr)
		if b.regions != nil && b.regions.screen && !meta.identifier && meta.component == httpValueOnly && len(embedRaw) >= 3 {
			meta.argument = argumentCandidate(loc, &meta, embedRaw)
			if meta.argument != 0 {
				b.regions.arguments = true
				if loc == LocHeader || loc == LocCookie && meta.argument != ragel.SyntaxJSON || meta.boundEvent {
					b.regions.fullTrackProof = true
				}
			} else if b.regions.business != nil && (loc == LocBody || loc == LocQuery) && selectionPrefix(valStr, &meta) {
				// Select the token plan only for requests with a possible
				// named operation. A configured alias may supply the key.
				b.regions.arguments = true
			}
		}
		b.views.fields = append(b.views.fields, meta)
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

func (s *httpTokenSketch) recordHash(h uint64) {
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 31
	bucket := int(h & (Dim2xHTTPSketchCount - 1))
	if (h>>7)&1 == 1 {
		s.acc[bucket] -= 1.0
	} else {
		s.acc[bucket] += 1.0
	}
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

// reqSliceString returns a zero-alloc substring of baseStr when sub is backed by base
// (enabled only when len(base) <= 4096 so large bodies are never pinned in memory).
func reqSliceString(base []byte, baseStr string, sub []byte) string {
	if len(sub) == 0 {
		return ""
	}
	if len(baseStr) == len(base) {
		off := cap(base) - cap(sub)
		if off >= 0 && off+len(sub) <= len(base) && &base[off] == &sub[0] {
			return baseStr[off : off+len(sub)]
		}
	}
	return string(sub)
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

// A zero entry ends a token. Folding here avoids separate ':' lookup,
// name validation and case conversion for a normal short header.
var lowerHTTPToken = func() (table [256]byte) {
	for i := range table {
		c := byte(i)
		if httpFieldName([]byte{c}) {
			table[i] = toLowerASCII(c)
		}
	}
	return
}()

func headerNameBytes(line []byte, dst *[48]byte) (int, []byte, []byte, bool) {
	for i, b := range line[:min(len(dst), len(line))] {
		if c := lowerHTTPToken[b]; c != 0 {
			dst[i] = c
		} else if b == ':' {
			return i, line[:i], dst[:i], i != 0
		} else {
			break
		}
	}
	// Match malformed and non-ASCII names against the original wire
	// spelling before trimming. Keep the legacy long-name case folding.
	colon := bytes.IndexByte(line, ':')
	if colon <= 0 {
		return colon, nil, nil, false
	}
	key := trimASCIISpaceBytes(line[:colon])
	var folded []byte
	if len(key) <= len(dst) {
		folded = dst[:len(key)]
		for i, b := range key {
			folded[i] = asciiLowerLUT[b]
		}
	} else {
		folded = bytes.ToLower(key)
	}
	return colon, key, folded, httpFieldName(line[:colon])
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
	request  requestScan
	response httpScanScratch
	embed    embedBatchWorkspace

	batch    httpParamBatch
	endpoint []byte
	vecs     []PVec2x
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
	var fd FlowDissection
	sc := flowScratchPool.Get().(*httpFlowScratch)
	var reqStr string
	if len(rawReq) <= 4096 {
		reqStr = string(rawReq)
	}
	sc.batch.views = views
	dissectHTTP(rawReq, rawResp, meta, reqStr, &fd, sc, nil, false)
	sc.batch.views = nil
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

	var rawPathBytes []byte

	// ==================== 1. Parse HTTP Request ====================
	if len(rawReq) > 0 {
		var body []byte

		reqLine, remLines := nextHTTPLine(rawReq)
		m, target, ambiguous := parseRequestLineBytes(reqLine)
		if ambiguous && sc.batch.regions != nil && sc.batch.regions.screen {
			sc.batch.stats.mark(HTTPAmbiguousTarget)
		}
		fd.Method = m
		httpBlock[Dim2xHTTPMethodRisk-88] = encodeMethodRisk(m)
		if wireSketch {
			sketch.addPrefixStr("M:", m)
		}

		rawPath, rawQuery := splitPathQueryBytes(target)
		rawPathBytes = rawPath
		fd.RawPath = reqSliceString(rawReq, reqStr, rawPath)

		pBatch := &sc.batch
		pBatch.init()
		unfoldHdrs := pBatch.regions != nil && pBatch.regions.screen && pBatch.regions.framing.UnfoldHeaders
		pBatch.wireIntegrity.beginRequest(m, rawReq, reqLine, target, rawPath, unfoldHdrs)
		untrustedEdge := false
		var screen *httpParamBatch
		decodeBytes := maxDeobfuscatedHTTPBodyBytes
		if pBatch.regions != nil && pBatch.regions.screen {
			screen = pBatch
			decodeBytes = pBatch.regions.decodeBytes
			untrustedEdge = pBatch.regions.framing.UntrustedClientIPHeaders
			if r := pBatch.regions; r.checkEnvelope {
				r.unsupportedLine = ambiguous || !supportedRequestLine(reqLine, target, rawReq, r.framing.WireMessage)
			}
		}
		sc.endpoint = append(sc.endpoint[:0], m...)
		sc.endpoint = append(sc.endpoint, ' ')
		endpoint, depth, dynCount := normalizePathInto(rawPath, rawReq, reqStr, sc.endpoint, pBatch)
		pathSlots := len(pBatch.slots)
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
			_ = extractPairs(rawQuery, rawReq, reqStr, LocQuery, pBatch, 48, false)
			if screen != nil {
				pBatch.emitHPPJoinedViews(LocQuery, qStart)
				longQuery := len(rawQuery) > maxProofBytes
				multiSlots := len(pBatch.slots)-qStart >= 2
				var hasPct, hasPctSep, hasAmp, hasSemi, hasComma, hasCRLF bool
				for qi := 0; qi < len(rawQuery); qi++ {
					switch rawQuery[qi] {
					case '%':
						hasPct = true
						if qi+2 < len(rawQuery) {
							c1 := rawQuery[qi+1]
							if c1 == '0' || c1 == '2' || c1 == '3' {
								hasPctSep = true
							}
						}
					case '&':
						hasAmp = true
					case ';':
						hasSemi = true
					case ',':
						hasComma = true
					case '\n', '\r':
						hasCRLF = true
					}
				}
				if multiSlots || longQuery || hasSemi || hasComma || hasCRLF || (hasPct && (hasAmp || hasPctSep)) {
					if !(!longQuery && !hasPct && !hasSemi && !hasCRLF && hppPlainDistinctAssignments(trimScalar(rawQuery), 0)) {
						if hp, overlong := hppRecordProof(rawQuery, true); overlong {
							pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, qStart, LocQuery)
						} else if hp.family != "" {
							if hp.family == ClassHTTPSmuggling {
								pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, qStart, LocQuery)
							} else {
								pBatch.wireIntegrity.recordFallback(wireAlertHPP, qStart)
							}
						}
					}
				}
			}
		}

		// Request Headers
		hdrCount := 0
		hdrParamCount := 0

		hasAcceptLang, hasSecFetch := false, false
		var fetchMode, pingTarget []byte
		var originSeen, markerConflict bool
		hasCL, hasTE := false, false
		isChunkedReq := false
		var reqContentEncoding, rawCT, rawTE []byte
		clCount := 0
		declaredSize := -1
		wafBypassHdr := 0.0
		var uaBytes []byte
		isUpload := 0.0

		// Defer one candidate Origin to the same Ragel batch as URI, UA
		// and body. Resolve it early only on duplicates or at the quota edge.
		hr := getRulesEngine().http()
		var origin, originHost []byte
		var referer []byte
		var repeatedReferer bool
		originIndex := 0
		finishOrigin := func(state *httpProtocolFlags) {
			if state == nil {
				_, _, _, state = sc.request.scan(nil, nil, nil, originHost, &pBatch.stats)
			}
			if state.HasFlag(hr.httpWireFlags.hostSSRFOrOAST) {
				if pBatch.regions != nil || hdrParamCount < 48 {
					pBatch.insert(originIndex, LocHeader, "origin", reqSliceString(rawReq, reqStr, origin), origin)
					hdrParamCount++
				} else if pBatch.reserveOverflow(LocHeader, len("origin")+len(origin), origin) {
					pBatch.addOverflow(LocHeader, "origin", reqSliceString(rawReq, reqStr, origin), origin)
				}
			}
			origin, originHost = nil, nil
		}
		addHeaderParam := func(name string, valBytes []byte) {
			if originHost != nil && hdrParamCount >= 47 {
				finishOrigin(nil)
			}
			if pBatch.regions != nil || hdrParamCount < 48 {
				pBatch.addBytes(LocHeader, name, reqSliceString(rawReq, reqStr, valBytes), valBytes)
				hdrParamCount++
			} else if pBatch.reserveOverflow(LocHeader, len(name)+len(valBytes), valBytes) {
				pBatch.addOverflow(LocHeader, name, reqSliceString(rawReq, reqStr, valBytes), valBytes)
			}
		}

		// Retain just the completed role on its originating field. The
		// scanner can admit short values without a syntax callback.
		addTypedHeader := func(name string, value []byte, admit bool) {
			proof := screen != nil && headerOperation(name, value)
			if admit || proof {
				pBatch.current.terminalCommand = proof
				addHeaderParam(name, value)
				pBatch.current.terminalCommand = false
			}
		}

		reqHasLF := len(remLines) > 0 || (len(rawReq) > 0 && rawReq[len(rawReq)-1] == '\n')
		reqTerm := len(rawReq) - len(remLines) - len(reqLine)
		sawCRLF := reqHasLF && reqTerm >= 2
		sawBareLF := reqHasLF && reqTerm == 1
		var kLowStack [48]byte
		var prevHdrStack [48]byte
		var prevHdrRaw []byte
		var (
			authHdrCount, proxyAuthHdrCount, fwdAuthHdrCount, cookieHdrCount int
			routeOverrideCount                                               int
			acceptHdrs                                                       [4][]byte
			nAcceptHdrs                                                      int
			seenHdrNames                                                     [48][]byte
			nSeenHdrNames                                                    int
			upgradeVal, connVal, teHdrVal                                    []byte
			wsKeyVal, wsVerVal, h2SettingsVal                                []byte
			hasWSKeyHdr, hasWSVerHdr, hasH2SettingsHdr                       bool
		)
		if screen != nil {
			tReq := trimScalar(reqLine)
			if (bytes.HasPrefix(tReq, []byte("PRI ")) && !bytes.Equal(tReq, []byte("PRI * HTTP/2.0"))) ||
				(sliceHasSuffixASCII(tReq, " http/0.9") && containsFoldSlice(remLines[:min(len(remLines), 512)], "host:")) {
				prev := len(pBatch.slots)
				pBatch.addBytes(LocPath, "_protocol", reqSliceString(rawReq, reqStr, reqLine), reqLine)
				if len(pBatch.slots) > prev {
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocPath)
				}
			} else if inlineEncodedRequestLineHeader(target) {
				prev := len(pBatch.slots)
				pBatch.addBytes(LocPath, "_protocol", reqSliceString(rawReq, reqStr, target), target)
				if len(pBatch.slots) > prev {
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocPath)
				}
			} else if wk := inspectOuterRequestLineAndPath(reqLine, rawPath); wk != wireAlertNone {
				pBatch.wireIntegrity.recordAlert(wk, -1, LocPath)
			}
		}
		hdrPreScanLen := min(len(remLines), 2048)
		hdrPreScanCleanNoNul := screen != nil && hdrPreScanLen > 0 && bytes.IndexByte(remLines[:hdrPreScanLen], 0) < 0
		hdrBlockStartRem := len(remLines)
		for len(remLines) > 0 {
			block := remLines
			var ln []byte
			ln, remLines = nextHTTPLine(remLines)
			if len(ln) == 0 {
				if !unfoldHdrs && len(block)-len(remLines) > 2 && hasMixedBareLFHeaders(rawReq, len(reqLine)) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleBareLF
				}
				body = remLines
				break
			}
			if !unfoldHdrs && len(rawReq)-len(remLines) <= 16384 {
				hasLF := len(remLines) > 0 || block[len(block)-1] == '\n'
				if hasLF {
					term := len(block) - len(remLines) - len(ln)
					if term >= 2 {
						sawCRLF = true
					} else if term == 1 {
						sawBareLF = true
					}
					if sawCRLF && sawBareLF {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleBareLF
					}
				}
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
			colon, kBytes, kLow, validName := headerNameBytes(ln, &kLowStack)
			if screen != nil && !(hdrPreScanCleanNoNul && hdrBlockStartRem-len(remLines) <= hdrPreScanLen) && bytes.IndexByte(ln, 0) >= 0 {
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
					var prevHdrLow []byte
					if pn := min(len(prevHdrRaw), len(prevHdrStack)); pn > 0 {
						for pi := 0; pi < pn; pi++ {
							prevHdrStack[pi] = asciiLowerLUT[prevHdrRaw[pi]]
						}
						prevHdrLow = prevHdrStack[:pn]
					}
					if ((ln[0] == ' ' || ln[0] == '\t') && criticalObsFoldLine(prevHdrLow, ln)) ||
						ln[0] == ':' || (ln[0] == ';' && string(prevHdrLow) == "cookie") ||
						looksLikeForgedLogEntry(ln) {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, slot, LocHeader)
					}
				}
				continue
			}
			prevHdrRaw = kBytes
			hdrCount++
			if screen != nil && nSeenHdrNames < len(seenHdrNames) {
				seenHdrNames[nSeenHdrNames] = kBytes
				nSeenHdrNames++
			}
			if screen != nil && !validName {
				pBatch.stats.mark(HTTPMalformedHeader)
				if (string(kLow) == "content-type" || string(kLow) == "authorization" || string(kLow) == "cookie") && len(kBytes) != colon {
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
			vBytes := trimASCIISpaceBytes(ln[colon+1:])
			if wireSketch {
				sketch.addPrefixLowerBytes("H:", kBytes)
			}

			switch string(kLow) {
			case "host":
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
				if hostDelimiters.Contains(vBytes) || (hostPoisoned && len(vBytes) > 0 && (screen == nil || (len(vBytes) <= decodeBytes && !screen.skipRegion(LocHeader, len(vBytes))))) {
					prev := len(pBatch.slots)
					addHeaderParam("host", vBytes)
					if hostPoisoned && len(pBatch.slots) > prev {
						pBatch.wireIntegrity.hostSlot = len(pBatch.slots) - 1
						pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, pBatch.wireIntegrity.hostSlot, LocHeader)
					}
				}
			case "content-type":
				if rawCT == nil && fd.ContentType == "" && screen != nil &&
					(httpEqualFold(vBytes, "application/json") || httpEqualFold(vBytes, "application/x-www-form-urlencoded")) {
					rawCT = vBytes
					if len(vBytes) == len("application/json") {
						fd.ContentType = "application/json"
					} else {
						fd.ContentType = "application/x-www-form-urlencoded"
					}
					screen.regions.declaredCT = fd.ContentType
					screen.regions.rpc = 0
					addTypedHeader("content-type", vBytes, false)
					break
				}
				prevMultipart := rawCT != nil && containsMIMEFoldASCII(rawCT, "multipart/")
				curMultipart := containsMIMEFoldASCII(vBytes, "multipart/")
				if screen != nil && (fd.ContentType != "" || len(vBytes) == 0) {
					pBatch.stats.mark(HTTPFramingConflict)
					if rawCT != nil && len(vBytes) > 0 && !httpEqualFold(rawCT, string(vBytes)) {
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
					}
				}
				if !prevMultipart || curMultipart {
					rawCT = vBytes
				}
				// The boundary is opaque. Avoid lowercasing its value or
				// treating its text as a charset or RPC media subtype.
				// Also recognize comma-prefixed or duplicate Content-Type parser differentials
				// (e.g., "application/x-www-form-urlencoded, multipart/form-data; boundary=...").
				const multipart = "multipart/form-data"
				if screen != nil && ((httpHasPrefixFold(vBytes, multipart) && (len(vBytes) == len(multipart) || vBytes[len(multipart)] == ';')) ||
					(prevMultipart && !curMultipart)) {
					fd.ContentType = multipart
				} else {
					fd.ContentType = screen.lowerContentType(vBytes)
				}
				if curMultipart || prevMultipart || containsMIMEFoldASCII(vBytes, "octet-stream") {
					isUpload = 0.95
				}
				if screen != nil {
					screen.regions.declaredCT = fd.ContentType
					screen.regions.rpc = rpcMedia(fd.ContentType)
				}
				if pBatch.isRPC(fd.ContentType) && httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.95 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.95
				}
				addTypedHeader("content-type", vBytes, headerValueDelimiters.Contains(vBytes))
			case "grpc-encoding", "connect-content-encoding":
				if screen != nil {
					if kLow[0] == 'g' {
						screen.regions.grpcCoding.set(vBytes)
					} else {
						screen.regions.connectCoding.set(vBytes)
					}
				}
				if len(vBytes) > 0 && isNonTrivialHeaderBytes(kLow, vBytes) {
					addHeaderParam(pBatch.headerName(kLow), vBytes)
				}
			case "content-encoding":
				if screen != nil && (reqContentEncoding != nil || len(vBytes) == 0) {
					pBatch.stats.mark(HTTPContentCoding)
				}
				reqContentEncoding = vBytes
				if headerValueDelimiters.Contains(vBytes) {
					addHeaderParam("content-encoding", vBytes)
				}
			case "x-signature", "x-hub-signature", "x-hub-signature-256", "x-stripe-signature", "x-webhook-token", "x-slack-signature":
				if httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.90 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.90
				}
				if pBatch.regions != nil && pBatch.regions.screen && headerStatementDelimiters.Contains(vBytes) {
					addHeaderParam(pBatch.headerName(kLow), vBytes)
				}
			case "user-agent":
				markerConflict = markerConflict || uaBytes != nil
				uaBytes = vBytes
				addHeaderParam("user-agent", vBytes)
			case "accept-language":
				hasAcceptLang = true
				addTypedHeader("accept-language", vBytes, headerValueDelimiters.Contains(vBytes))
			case "sec-fetch-mode":
				hasSecFetch = true
				markerConflict = markerConflict || fetchMode != nil
				fetchMode = vBytes
				if headerQuotedDelimiters.Contains(vBytes) {
					addHeaderParam("sec-fetch-mode", vBytes)
				}
			case "sec-ch-ua":
				hasSecFetch = true
				if headerQuotedDelimiters.Contains(vBytes) {
					addHeaderParam("sec-ch-ua", vBytes)
				}
			case "authorization", "x-api-key", "x-auth-token":
				if string(kLow) == "authorization" {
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
					addTypedHeader(internAuthHeaderName(kLow), authVal, true)
				}
				if screen != nil && (authHdrCount > 1 || (string(kLow) == "x-api-key" && httpEqualFold(vBytes, "null"))) {
					slot := -1
					if len(pBatch.slots) > prev {
						slot = len(pBatch.slots) - 1
					}
					pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
					pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, slot, LocHeader)
				}
			case "cookie":
				cookieHdrCount++
				if httpBlock[Dim2xHTTPHasAuth-88] < 0.8 {
					httpBlock[Dim2xHTTPHasAuth-88] = 0.8
				}
				_, orphanHdrInject := extractCookiePairs(vBytes, rawReq, reqStr, pBatch, 24)
				if screen != nil && ((cookieHdrCount > 1 && !bytes.HasSuffix(trimScalar(reqLine), []byte(" HTTP/2"))) ||
					orphanHdrInject) {
					pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
					pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocCookie)
				}
			case "content-length":
				if screen != nil && len(vBytes) == 0 {
					pBatch.stats.mark(HTTPBodyLengthMismatch)
				}
				badCLName := len(kBytes) != colon
				leadingZeroOrOverflowCL := (len(vBytes) > 1 && vBytes[0] == '0') || len(vBytes) >= 16
				if badCLName || leadingZeroOrOverflowCL {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleCLConflict
					if wafBypassHdr < 0.95 {
						wafBypassHdr = 0.95
					}
				}
				hasCL = true
				clCount++
				declaredSize = 0
				clAdded := false
				for ci := 0; ci < len(vBytes); ci++ {
					if vBytes[ci] < '0' || vBytes[ci] > '9' {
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
						clAdded = true
						declaredSize = -1
						break
					}
					if declaredSize <= len(rawReq) {
						declaredSize = declaredSize*10 + int(vBytes[ci]-'0')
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
			case "transfer-encoding":
				badTEName := len(kBytes) != colon
				rawAfterColon := ln[colon+1:]
				badTERawWS := hasRawTEAnomaly(rawAfterColon) || bytes.HasSuffix(trimScalar(reqLine), []byte(" HTTP/1.0"))
				nonCanonicalTE := hasTE || len(vBytes) == 0 || !httpEqualFold(vBytes, "chunked") || badTEName || badTERawWS
				if screen != nil && (hasTE || !httpEqualFold(vBytes, "chunked")) {
					pBatch.stats.mark(HTTPTransferCoding)
					if len(vBytes) > 0 && !httpEqualFold(vBytes, "chunked") {
						pBatch.stats.mark(HTTPUnsupportedCoding)
					}
				}
				dupTE := hasTE
				hasTE = true
				rawTE = vBytes
				teHasChunked := containsMIMEFoldASCII(vBytes, "chunked")
				if teHasChunked {
					isChunkedReq = true
				}
				// Flag obfuscated TE.TE smuggling when Transfer-Encoding has OWS before colon,
				// stacked/quoted/obfuscated chunked token (e.g., "gzip, chunked", "xchunked", "\"chunked\""),
				// non-canonical padding, HTTP/1.0 TE, or multiple Transfer-Encoding headers.
				teObfuscated := badTEName || badTERawWS || dupTE || (nonCanonicalTE && (teHasChunked || headerValueDelimiters.Contains(vBytes)))
				if teObfuscated {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					if wafBypassHdr < 0.96 {
						wafBypassHdr = 0.96
					}
				}
				if headerValueDelimiters.Contains(vBytes) || (teObfuscated && len(vBytes) > 0 && (screen == nil || (len(vBytes) <= decodeBytes && !screen.skipRegion(LocHeader, len(vBytes))))) {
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
			case "referer":
				repeatedReferer = repeatedReferer || referer != nil
				referer = vBytes
				addHeaderParam("referer", vBytes)
			case "origin":
				markerConflict = markerConflict || originSeen
				originSeen = true
				if originHost != nil {
					finishOrigin(nil)
				}
				host, ok := browserOriginHost(vBytes)
				if !ok {
					addHeaderParam("origin", vBytes)
				} else if host != nil {
					origin, originHost, originIndex = vBytes, host, len(pBatch.slots)
				}
			default:
				if screen != nil {
					switch string(kLow) {
					case "proxy-authorization":
						proxyAuthHdrCount++
					case "x-forwarded-authorization", "x-authorization":
						fwdAuthHdrCount++
					case "accept":
						if nAcceptHdrs < len(acceptHdrs) {
							acceptHdrs[nAcceptHdrs] = vBytes
							nAcceptHdrs++
						}
					case "te":
						teHdrVal = vBytes
					case "trailer":
						trRem := vBytes
						for len(trRem) > 0 {
							tk, trTail, trMore := takeOperand(trRem, ',')
							tk = trimASCIISpaceBytes(tk)
							if len(tk) > 0 {
								if isForbiddenChunkTrailerKey(tk) {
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
					case "connection":
						connVal = vBytes
						if !httpEqualFold(vBytes, "keep-alive") && !httpEqualFold(vBytes, "close") &&
							(containsMIMEFoldASCII(vBytes, "x-admin") || containsMIMEFoldASCII(vBytes, "x-auth") || containsMIMEFoldASCII(vBytes, "x-forwarded")) {
							pBatch.wireIntegrity.trust |= HTTPTrustMultiHeaderConflict
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case "upgrade":
						upgradeVal = vBytes
					case "sec-websocket-key":
						wsKeyVal, hasWSKeyHdr = vBytes, true
					case "sec-websocket-version":
						wsVerVal, hasWSVerHdr = vBytes, true
					case "http2-settings":
						h2SettingsVal, hasH2SettingsHdr = vBytes, true
					case "x-original-url", "x-rewrite-url", "x-override-url", "x-envoy-original-path":
						routeOverrideCount++
					case "x-transfer-encoding", "transfer-encode", "transfer_encoding", "content_length", "x-http-version", "grpc-status":
						pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
					case "x-admin":
						if isBoolTrueVal(vBytes) {
							pBatch.wireIntegrity.trust |= HTTPTrustRouteOverride
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case "x-role", "x-user":
						if isHighRoleVal(vBytes) {
							pBatch.wireIntegrity.trust |= HTTPTrustRouteOverride
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case "from":
						if httpHasPrefixFold(vBytes, "admin@") {
							pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
							pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
						}
					case "x-forwarded-prefix":
						if bytes.Contains(vBytes, []byte("..")) || httpHasPrefixFold(vBytes, "/admin") || httpHasPrefixFold(vBytes, "/internal") {
							pBatch.wireIntegrity.trust |= HTTPTrustRouteOverride
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case "x-requested-with":
						if bytes.IndexByte(vBytes, ';') >= 0 {
							pBatch.wireIntegrity.trust |= HTTPTrustSyntaxInjection
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					case "x_forwarded_for":
						if containsMIMEFoldASCII(vBytes, "127.0.0.1") || containsMIMEFoldASCII(vBytes, "localhost") {
							pBatch.wireIntegrity.trust |= HTTPTrustLoopbackSpoof
							pBatch.wireIntegrity.recordAlert(wireAlertTrustHeader, -1, LocHeader)
						}
					}
				}
				if tKind, interned := classifyTrustHeader(kLow); tKind != trustHeaderNone {
					if screen != nil && screen.regions.publishedBytes != 0 && tKind == trustHeaderMethodOverride {
						screen.regions.publishedBytes = 0
					}
					hName := interned
					if hName == "" {
						hName = pBatch.headerName(kLow)
					}
					candSlot := len(pBatch.slots)
					sScore := pBatch.wireIntegrity.inspectTrustHeader(tKind, hName, vBytes, candSlot, untrustedEdge)
					if sScore > wafBypassHdr {
						wafBypassHdr = sScore
					}
					poisonedThis := pBatch.wireIntegrity.alertSlot == candSlot
					legacyNeedsScan := isLegacyScannedTrustHeader(hName) &&
						(tKind != trustHeaderIPChain && tKind != trustHeaderSingleIP || headerValueDelimiters.Contains(vBytes))
					if poisonedThis || sScore > 0 || legacyNeedsScan || headerValueDelimiters.Contains(vBytes) {
						addHeaderParam(hName, vBytes)
						if poisonedThis && len(pBatch.slots) == candSlot {
							pBatch.wireIntegrity.alertSlot = -1
						}
					}
					continue
				}
				if screen != nil && (string(kLow) == "set-cookie" || string(kLow) == "location" || string(kLow) == "x-mailer" ||
					string(kLow) == "subject" || string(kLow) == "injected-log") && len(vBytes) > 0 {
					prev := len(pBatch.slots)
					addHeaderParam(pBatch.headerName(kLow), vBytes)
					if len(pBatch.slots) > prev {
						pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, len(pBatch.slots)-1, LocHeader)
					}
					continue
				}
				if screen != nil && screen.regions.framing.UnfoldHeaders && startsContinuation(remLines) {
					var foldLine []byte
					foldLine, _ = nextHTTPLine(remLines)
					if len(foldLine) > 0 && (foldLine[0] == ' ' || foldLine[0] == '\t') && criticalObsFoldLine(kLow, foldLine) {
						prev := len(pBatch.slots)
						addHeaderParam(pBatch.headerName(kLow), foldLine)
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
				if screen != nil && string(kLow) == "ping-to" {
					markerConflict = markerConflict || pingTarget != nil
					pingTarget = vBytes
				}
				if screen != nil && screen.regions.publishedBytes != 0 {
					switch string(kLow) {
					case "x-http-method-override", "x-http-method", "x-method-override", "x-forwarded-method", "x-forwarded-uri", "x-original-method":
						screen.regions.publishedBytes = 0
					}
				}
				if len(vBytes) > 0 && isNonTrivialHeaderBytes(kLow, vBytes) {
					addTypedHeader(pBatch.headerName(kLow), vBytes, true)
				}
			}
		}
		if screen != nil && body == nil {
			pBatch.stats.mark(HTTPMalformedHeader)
		}
		if screen != nil && fd.Method == "GET" && hasTE && isChunkedReq && !hasCL && len(body) == 0 {
			slot := pBatch.wireIntegrity.teSlot
			if slot < 0 && len(rawTE) > 0 {
				prev := len(pBatch.slots)
				addHeaderParam("transfer-encoding", rawTE)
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
			if hasCL && containsMIMEFoldASCII(teHdrVal, "chunked") {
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
			if fd.Host != "" {
				tReqLine := trimScalar(reqLine)
				if bytes.HasSuffix(tReqLine, []byte(" HTTP/1.0")) {
					pBatch.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
				} else if bytes.HasSuffix(tReqLine, []byte(" HTTP/2")) && !(fd.Method == "GET" && string(rawPath) == "/") {
					pBatch.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
				}
			}
			if fd.Method == "POST" && bytes.HasPrefix(rawPath, []byte("/api/")) && len(trimASCIISpaceBytes(body)) == 0 &&
				len(rawQuery) > 0 && bytes.IndexByte(rawQuery, '[') < 0 && !containsMIMEFoldASCII(rawQuery, "%5b") &&
				isSingleQueryMethodOverride(rawQuery) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocQuery)
			}
			if len(body) > 0 && len(rawCT) >= 9 && (strings.Contains(fd.ContentType, "multipart/") || containsMIMEFoldASCII(rawCT, "boundary=")) {
				if (containsMIMEFoldASCII(rawCT, "boundary=--") && (bytes.HasSuffix(rawCT, []byte("boundary=--")) || bytes.HasSuffix(rawCT, []byte(`boundary="--"`)))) ||
					hasRecordMultipartBoundaryAnomaly(rawCT, body) {
					pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
					pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocHeader)
				}
			}
			if hasTE && httpEqualFold(rawTE, "identity") && bytes.Contains(body, []byte("\r\n0\r\n\r\n")) {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if hasTE && isChunkedReq && bytes.HasPrefix(trimASCIISpaceBytes(body), []byte("--")) &&
				containsMIMEFoldASCII(body, "content-disposition: form-data;") {
				pBatch.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				pBatch.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
			if strings.HasPrefix(fd.ContentType, "text/plain") && len(body) >= 24 &&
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
					pBatch.addBytes(LocBody, "_smuggled", reqSliceString(rawReq, reqStr, surplus), surplus)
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
		isBinaryRPC := pBatch.isRPC(fd.ContentType)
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
		multipart := screen != nil && strings.Contains(fd.ContentType, "multipart/")
		media := screen != nil && len(reqBody) > 0 && (strings.HasPrefix(fd.ContentType, "image/") ||
			fd.ContentType == "application/octet-stream") && screen.screenMedia(reqBody)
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
			(isBinaryRPC && screen.regions.framing.RestoreLatin1Binary || multipart && screen.regions.framing.ProtobufPart && httpEqualFold(rawCT, "multipart/form-data")) {
			if dec := screen.recordProto(reqBody); dec != nil {
				reqBody, reqBodyDecoded = dec, true
				if source != nil {
					source.Transcoded = true
				}
			}
		}
		if screen != nil && screen.regions.framing.Base64JSON &&
			screen.stats.Issues&(HTTPTransferCoding|HTTPChunkFraming|HTTPContentCoding|HTTPCharsetError|HTTPBodyDecodeLimit) == 0 {
			if dec := screen.decodeBase64JSON(reqBody, fd.ContentType); dec != nil {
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
			mediaType, _, _ := strings.Cut(fd.ContentType, ";")
			if strings.Trim(mediaType, " \t") == "application/x-www-form-urlencoded" {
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
				fd.ContentType == "text/ping" && string(fetchMode) == "no-cors" &&
					(bytes.HasPrefix(pingTarget, []byte("https://")) || bytes.HasPrefix(pingTarget, []byte("http://"))) &&
					httpEqualFold(body[:len(body)-1], fd.ContentType[len("text/"):])) {
			screen.regions.markerBytes = uint8(len(body))
		}
		pathSc, uaSc, bodySc, originSc := sc.request.scan(rawPath, uaBytes, bodyData, originHost, &pBatch.stats)
		if originSc != nil {
			// Corroborate a page domain before considering timing metadata.
			// Neither header establishes a trusted caller.
			if screen != nil && m == "POST" && !markerConflict && !repeatedReferer && fd.Host != "" &&
				len(uaBytes) > 0 && string(fetchMode) == "cors" && wafBypassHdr == 0 &&
				clCount == 1 && declaredSize == len(body) && !hasTE && reqContentEncoding == nil &&
				!reqBodyDecoded && !screen.regions.contentDecoded && !originSc.HasFlag(hr.httpWireFlags.hostSSRFOrOAST) &&
				(fd.ContentType == "multipart/form-data" || fd.ContentType == "application/json") &&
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
		if pathSc != nil && (pathSc.HasFlag(hr.pathFlags.sensitive) || rawPath[min(len(rawPath), 256)-1] == '~' ||
			screen != nil && len(rawPath) >= 7 && rawPath[0] == '/' && rawPath[1] == '/' && pathNormalizationProof(rawPath, true).family != "" ||
			screen != nil && len(rawPath) <= maxNumericView && pathSc.HasFlag(hr.pathFlags.commentGap) && commentSQLPath.Match(rawPath)) {
			// Keep the original path/query/header order after deferred path scoring.
			pBatch.insert(pathSlots, LocPath, "_uri_path", fd.RawPath, rawPath)
		}
		scoreUserAgent2xBytes(uaSc, hasAcceptLang, hasSecFetch, hdrCount, &httpBlock)
		pBatch.formHint = bodySc != nil && bodySc.HasFlag(hr.httpWireFlags.bodyDispHdr)
		// Request Body
		if screen != nil && len(bodyTrim) == 0 && len(reqBody) > 0 && !media {
			if jsonType, _ := jsonMedia(fd.ContentType); jsonType {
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
			extractBodyParams2x(bodyTrim, bodyData, reqBaseForBody, reqStrForBody, fd.ContentType, rawCT, pBatch, &sketch, bodyLimit)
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
				strings.HasPrefix(fd.ContentType, "application/x-www-form-urlencoded") {
				if rep := findCrossLocationQueryFormConflict(pBatch); rep > 0 {
					pBatch.regions.indexReplacement = rep
				}
			}
			if w := &pBatch.wireIntegrity; w.alertKind != wireAlertNone && (w.alertSlot < 0 || w.alertSlot >= len(pBatch.slots)) {
				if len(pBatch.slots) > 0 {
					w.alertSlot = 0
				} else if len(rawReq) > 0 && decodeBytes > 0 {
					proto := rawReq[:1]
					pBatch.addBytes(LocPath, "_protocol", reqSliceString(rawReq, reqStr, proto), proto)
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
					pBatch.addBytes(LocPath, "_protocol", reqSliceString(rawReq, reqStr, proto), proto)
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
			sc.vecs = embedPayload2xBatch(pBatch.rawSlices, SensitivityBalanced, sc.vecs, &sc.embed, pBatch)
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
				slot.Vec2x = sc.vecs[i]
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
		pooled88 = poolParamVectors2x(fd.Params, &httpBlock)
		copy(fd.AggPayloadVec[:], pooled88[:DimPVec])
	}

	// ==================== 2. Parse HTTP Response ====================
	if len(rawResp) > 0 {
		httpBlock[Dim2xHasRespCtx-88] = 1.0
		var body []byte
		authChal := 0.0
		exportHdr := 0.0

		statusLine, remLines := nextHTTPLine(rawResp)
		status := parseStatusCode(statusLine)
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
		isChunkedResp := false
		var respContentEncoding []byte
		for len(remLines) > 0 {
			var ln []byte
			ln, remLines = nextHTTPLine(remLines)
			if len(ln) == 0 {
				body = remLines
				break
			}
			colon, kBytes, kLow, _ := headerNameBytes(ln, &kLowStack)
			if colon <= 0 {
				continue
			}
			vBytes := trimASCIISpaceBytes(ln[colon+1:])
			sketch.addPrefixLowerBytes("RH:", kBytes)

			switch string(kLow) {
			case "content-type":
				fd.RespContentType = internLowerContentType(vBytes)
			case "content-encoding":
				respContentEncoding = vBytes
			case "transfer-encoding":
				if containsMIMEFoldASCII(vBytes, "chunked") {
					isChunkedResp = true
				}
			case "www-authenticate":
				authChal = 0.85
			case "location":
				if containsMIMEFoldASCII(vBytes, "login") || containsMIMEFoldASCII(vBytes, "auth") || containsMIMEFoldASCII(vBytes, "sso") {
					authChal = 0.75
				}
			case "content-disposition":
				if containsMIMEFoldASCII(vBytes, "attachment") || containsMIMEFoldASCII(vBytes, "filename=") {
					exportHdr = 0.92
				}
			}
		}
		if float32(authChal) > httpBlock[Dim2xHTTPStatus401403-88] {
			httpBlock[Dim2xHTTPStatus401403-88] = float32(authChal)
		}

		respBody := body
		respDecoded := false
		if isChunkedResp && len(respBody) > 0 {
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

		sc.analyzeResponseBody2x(respBody, fd.RespContentType, &httpBlock, &sketch)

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
		if fd.Method == "POST" && hasDynamicScriptExt(rawPathBytes) && httpBlock[Dim2xHTTPBrowserUA-88] < 0.6 &&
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

func internAuthHeaderName(kLow []byte) string {
	switch string(kLow) {
	case "authorization":
		return "authorization"
	case "x-api-key":
		return "x-api-key"
	case "x-auth-token":
		return "x-auth-token"
	default:
		return string(kLow)
	}
}

func internIPHeaderName(kLow []byte) string {
	switch string(kLow) {
	case "x-forwarded-for":
		return "x-forwarded-for"
	case "x-real-ip":
		return "x-real-ip"
	case "x-client-ip":
		return "x-client-ip"
	case "x-custom-ip-authorization":
		return "x-custom-ip-authorization"
	case "true-client-ip":
		return "true-client-ip"
	default:
		return string(kLow)
	}
}

func internLowerContentType(vBytes []byte) string {
	return (*httpParamBatch)(nil).lowerContentType(vBytes)
}

func (b *httpParamBatch) lowerContentType(vBytes []byte) string {
	var lowBuf [64]byte
	if len(vBytes) <= len(lowBuf) {
		low := lowBuf[:len(vBytes)]
		for i := 0; i < len(vBytes); i++ {
			low[i] = asciiLowerLUT[vBytes[i]]
		}
		switch string(low) {
		case "application/json":
			return "application/json"
		case "application/json; charset=utf-8":
			return "application/json; charset=utf-8"
		case "application/json;charset=utf-8":
			return "application/json;charset=utf-8"
		case "application/x-www-form-urlencoded":
			return "application/x-www-form-urlencoded"
		case "text/html":
			return "text/html"
		case "text/html; charset=utf-8":
			return "text/html; charset=utf-8"
		case "text/plain":
			return "text/plain"
		case "text/plain; charset=utf-8":
			return "text/plain; charset=utf-8"
		case "multipart/form-data":
			return "multipart/form-data"
		case "application/octet-stream":
			return "application/octet-stream"
		}
		if b != nil {
			return b.headerName(low)
		}
		return string(low)
	}
	return strings.ToLower(string(vBytes))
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

// The detector also accepts partial records from log importers. A shadow
// decision needs a single, unambiguous HTTP/1.x envelope. Check only the
// boundaries and a bounded method, while the parser owns the target.
func supportedRequestLine(line, target, raw []byte, wire bool) bool {
	n := len(line)
	m := n - len(target) - len("  HTTP/1.1")
	if m <= 0 || m > 32 || len(target) == 0 || line[m] != ' ' || !httpFieldName(line[:m]) {
		return false
	}
	if v := string(line[n-9:]); v != " HTTP/1.0" && v != " HTTP/1.1" {
		return false
	}
	return len(raw) > n && (!wire && raw[n] == '\n' || len(raw) > n+1 && raw[n] == '\r' && raw[n+1] == '\n')
}

func parseRequestLineBytes(line []byte) (method string, target []byte, ambiguous bool) {
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 <= 0 {
		return "GET", line, true
	}
	mBytes := line[:sp1]
	switch {
	case len(mBytes) == 3 && (mBytes[0]|0x20) == 'g' && (mBytes[1]|0x20) == 'e' && (mBytes[2]|0x20) == 't':
		method = "GET"
	case len(mBytes) == 4 && (mBytes[0]|0x20) == 'p' && (mBytes[1]|0x20) == 'o' && (mBytes[2]|0x20) == 's' && (mBytes[3]|0x20) == 't':
		method = "POST"
	case len(mBytes) == 3 && (mBytes[0]|0x20) == 'p' && (mBytes[1]|0x20) == 'u' && (mBytes[2]|0x20) == 't':
		method = "PUT"
	case len(mBytes) == 6 && httpHasPrefixFold(mBytes, "delete"):
		method = "DELETE"
	case len(mBytes) == 5 && httpHasPrefixFold(mBytes, "patch"):
		method = "PATCH"
	case len(mBytes) == 4 && httpHasPrefixFold(mBytes, "head"):
		method = "HEAD"
	case len(mBytes) == 7 && httpHasPrefixFold(mBytes, "options"):
		method = "OPTIONS"
	default:
		method = strings.ToUpper(string(mBytes))
	}
	rest := line[sp1+1:]
	for len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	if sp2 := bytes.IndexByte(rest, ' '); sp2 >= 0 {
		// A proxy or log exporter may have decoded spaces in the target.
		// Retain the entire value for inspection and flag uncertain framing.
		if version := rest[sp2+1:]; len(version) > 8 || !bytes.HasPrefix(version, []byte("HTTP/")) {
			if last := bytes.LastIndex(rest[sp2:], []byte(" HTTP/")); last > 0 {
				return method, rest[:sp2+last], true
			}
			return method, rest, true
		}
		return method, rest[:sp2], sp2 == 0
	}
	return method, rest, true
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

func splitPathQueryBytes(target []byte) (pathPart, queryPart []byte) {
	// Only strip scheme://authority for RFC 7230 absolute-form proxy requests (e.g. "GET http://host/path?q=1"),
	// NEVER when target is origin-form ("/api/fetch?url=http://169.254.169.254/...") where "://" appears inside query!
	if len(target) > 0 && target[0] != '/' {
		if idx := bytes.Index(target, []byte("://")); idx > 0 {
			qPos := bytes.IndexByte(target, '?')
			slPos := bytes.IndexByte(target, '/')
			if (qPos < 0 || idx < qPos) && (slPos < 0 || idx < slPos) {
				validScheme := (target[0] >= 'a' && target[0] <= 'z') || (target[0] >= 'A' && target[0] <= 'Z')
				for i := 1; validScheme && i < idx; i++ {
					c := target[i]
					validScheme = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
						(c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
				}
				if validScheme {
					rest := target[idx+3:]
					// An absolute target may omit its path. A slash in a
					// query value must never move the authority boundary.
					end := bytes.IndexAny(rest, "/?")
					if end < 0 {
						return target[idx+1 : idx+2], nil
					}
					if rest[end] == '?' {
						return target[idx+1 : idx+2], rest[end+1:]
					}
					target = rest[end:]
				}
			}
		}
	}
	if q := bytes.IndexByte(target, '?'); q >= 0 {
		return target[:q], target[q+1:]
	}
	return target, nil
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

func (b *httpParamBatch) insert(i int, loc ParamLocation, name, val string, raw []byte) {
	n := len(b.slots)
	b.addBytes(loc, name, val, raw)
	if len(b.slots) == n {
		return
	}
	moveLastTo(b.slots, i)
	moveLastTo(b.rawSlices, i)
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

func isEmbeddedURLSchemeSeg(seg []byte) bool {
	if len(seg) < 4 {
		return false
	}
	if seg[len(seg)-1] == ':' {
		scheme := seg[:len(seg)-1]
		for i := 0; i < len(scheme); i++ {
			c := scheme[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))) {
				return false
			}
		}
		return httpHasPrefixFold(seg, "http:") || httpHasPrefixFold(seg, "https:") ||
			httpHasPrefixFold(seg, "gopher:") || httpHasPrefixFold(seg, "dict:") ||
			httpHasPrefixFold(seg, "file:") || httpHasPrefixFold(seg, "ftp:") ||
			httpHasPrefixFold(seg, "tftp:") || httpHasPrefixFold(seg, "ldap:") ||
			httpHasPrefixFold(seg, "ldaps:") || httpHasPrefixFold(seg, "rmi:") ||
			httpHasPrefixFold(seg, "phar:") || httpHasPrefixFold(seg, "expect:")
	}
	// Partially encoded scheme opener followed by literal slash, e.g. /preview/https%3A//169.254.169.254/latest
	return httpHasPrefixFold(seg, "http%3a") || httpHasPrefixFold(seg, "https%3a") ||
		httpHasPrefixFold(seg, "gopher%3a") || httpHasPrefixFold(seg, "dict%3a") || httpHasPrefixFold(seg, "file%3a")
}

func isEmbeddedHostAuthoritySeg(seg []byte) bool {
	if len(seg) < 4 {
		return false
	}
	if seg[0] == '[' && seg[len(seg)-1] == ']' && bytes.IndexByte(seg, ':') > 0 {
		return true
	}
	if seg[0] >= '0' && seg[0] <= '9' && (bytes.IndexByte(seg, '.') > 0 || httpHasPrefixFold(seg, "0x")) {
		s, r := scoreObfuscatedNumericHost(seg)
		return s > 0 || r > 0
	}
	return false
}

// Collect segment facts in one pass. Repeated pluses can delimit an
// embedded expression, but a plus in a path is still a literal byte.
const (
	pathNonDigit = 1 << iota
	pathNonHex
	pathSpecial
	pathHigh
	pathPercent
	pathPlus
)

var pathClasses = func() (classes [256]byte) {
	for i := range classes {
		c := byte(i)
		if c < '0' || c > '9' {
			classes[i] |= pathNonDigit
		}
		if unhex(c) < 0 {
			classes[i] |= pathNonHex
		}
		if c >= 0x80 {
			classes[i] |= pathHigh
		}
	}
	for _, c := range []byte("'\"<>()${};|%") {
		classes[c] |= pathSpecial
	}
	classes['%'] |= pathPercent
	classes['+'] |= pathPlus
	return
}()

func pathFacts(seg []byte) (mask byte, plus int) {
	for _, c := range seg {
		kind := pathClasses[c]
		mask |= kind
		plus += int(kind&pathPlus) / pathPlus
	}
	return
}

func normalizePathInto(rawPath, reqBase []byte, reqStr string, tplBuf []byte, pb *httpParamBatch) (endpoint []byte, depth, dynCount int) {
	if len(rawPath) == 0 || (len(rawPath) == 1 && rawPath[0] == '/') {
		return append(tplBuf, '/'), 0, 0
	}
	lo := 0
	for lo < len(rawPath) && rawPath[lo] == '/' {
		lo++
	}
	hi := len(rawPath)
	for hi > lo && rawPath[hi-1] == '/' {
		hi--
	}
	if lo >= hi {
		return append(tplBuf, '/'), 0, 0
	}

	prefixLen := len(tplBuf)

	addPath := func(index int, val []byte) {
		if pb.regions != nil || len(pb.slots) < 48 {
			pb.addBytes(LocPath, pathIndexName(index), reqSliceString(reqBase, reqStr, val), val)
		} else if pb.reserveOverflow(LocPath, len(val), val) {
			pb.addOverflow(LocPath, pathIndexName(index), reqSliceString(reqBase, reqStr, val), val)
		}
	}
	segIdx := 0
	pos := lo
	for pos <= hi {
		slash := bytes.IndexByte(rawPath[pos:hi], '/')
		var segStart, segEnd, nextPos int
		hasMoreSegs := false
		if slash < 0 {
			segStart, segEnd = pos, hi
			nextPos = hi + 1
		} else {
			segStart, segEnd = pos, pos+slash
			nextPos = pos + slash + 1
			hasMoreSegs = true
		}
		seg := rawPath[segStart:segEnd]
		curIdx := segIdx
		segIdx++
		pos = nextPos

		if len(seg) == 0 {
			continue
		}

		// Preserve path-embedded URLs (e.g. /preview/http://169.254.169.254/latest or /proxy/https%3A//...)
		// as a single intact LocPath parameter instead of shattering scheme and authority across '/' splits!
		mask, plus := pathFacts(seg)
		if hasMoreSegs && (seg[len(seg)-1] == ':' || mask&pathPercent != 0) && isEmbeddedURLSchemeSeg(seg) {
			emb := rawPath[segStart:]
			depth++
			dynCount++
			tplBuf = append(tplBuf, "/{suspect}"...)
			addPath(curIdx, emb)
			if pb.regions != nil && pb.regions.screen {
				pb.regions.pathField = len(pb.slots)
			}
			break
		}

		before := len(pb.slots)
		depth++
		switch {
		case mask&pathNonDigit == 0:
			tplBuf = append(tplBuf, "/{int}"...)
			dynCount++
			addPath(curIdx, seg)
		case isUUIDSegBytes(seg):
			tplBuf = append(tplBuf, "/{uuid}"...)
			dynCount++
			addPath(curIdx, seg)
		case len(seg) >= 16 && mask&pathNonHex == 0:
			tplBuf = append(tplBuf, "/{hex}"...)
			dynCount++
			addPath(curIdx, seg)
		case mask&pathSpecial != 0 || (len(seg) == 2 && seg[0] == '.' && seg[1] == '.') || isEmbeddedHostAuthoritySeg(seg):
			tplBuf = append(tplBuf, "/{suspect}"...)
			dynCount++
			addPath(curIdx, seg)
		default:
			// Extra screening regions do not change the endpoint template,
			// dynamic segment count or legacy embedding. Charge the usual
			// field and byte budgets and preserve the original spelling.
			if pb.regions != nil && pb.regions.screen && ((plus >= 2 && len(seg) >= 6) || isCandidateBase64PathSeg(seg) ||
				!hasMoreSegs && uploadRequestPathProof(rawPath).family != "") {
				addPath(curIdx, seg)
			}
			tplBuf = append(tplBuf, '/')
			if mask&pathHigh != 0 {
				tplBuf = append(tplBuf, strings.ToLower(string(seg))...)
			} else {
				for i := 0; i < len(seg); i++ {
					tplBuf = append(tplBuf, asciiLowerLUT[seg[i]])
				}
			}
		}
		if segEnd == len(rawPath) && pb.regions != nil && pb.regions.screen {
			pb.regions.pathLeaf = len(seg)
			if len(pb.slots) > before {
				pb.regions.pathField = len(pb.slots)
			}
		}
	}
	if len(tplBuf) == prefixLen {
		return append(tplBuf, '/'), depth, dynCount
	}
	return tplBuf, depth, dynCount
}

// Extra text regions are only useful if the decoded prefix could be
// printable UTF-8. Validate its first two quartets before competing for
// field slots. A rune split at the peek boundary remains a candidate.
// Existing dynamic, escaped and suspicious segments are not gated here.
func isCandidateBase64PathSeg(b []byte) bool {
	if len(b) < 12 || len(b) > 2048 || len(b)%4 == 1 {
		return false
	}
	var prefix [6]byte
	for i := 0; i < 2; i++ {
		v := b[4*i : 4*i+4]
		x, y, z, t := httpBase64Index[v[0]], httpBase64Index[v[1]], httpBase64Index[v[2]], httpBase64Index[v[3]]
		if x|y|z|t >= 64 {
			return false
		}
		prefix[i*3] = x<<2 | y>>4
		prefix[i*3+1] = y<<4 | z>>2
		prefix[i*3+2] = z<<6 | t
	}
	for text := prefix[:]; len(text) > 0; {
		c := text[0]
		if c < utf8.RuneSelf {
			if c < 32 && c != '\r' && c != '\n' && c != '\t' || c == 127 {
				return false
			}
			text = text[1:]
			continue
		}
		if !utf8.FullRune(text) {
			break
		}
		_, n := utf8.DecodeRune(text)
		if n == 1 {
			return false
		}
		text = text[n:]
	}
	padded := b[len(b)-1] == '='
	if padded {
		if len(b)%4 != 0 {
			return false
		}
		b = b[:len(b)-1]
		if b[len(b)-1] == '=' {
			b = b[:len(b)-1]
		}
	}
	var upper, lower bool
	for _, c := range b {
		if httpBase64Index[c] == 0xff {
			return false
		}
		upper = upper || c >= 'G' && c <= 'Z'
		lower = lower || c >= 'g' && c <= 'z'
	}
	return padded || upper && lower
}

var httpBase64Index = func() [256]uint8 {
	t := stdB64DecLUT
	t['-'], t['_'] = 62, 63
	return t
}()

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

func isNonTrivialHeaderBytes(kLow, val []byte) bool {
	if len(kLow) >= 2 && kLow[0] == 'x' && kLow[1] == '-' {
		return true
	}
	switch string(kLow) {
	case "accept":
		return headerParameterDelimiters.Contains(val) && !isAcceptNegotiation(val)
	case "accept-encoding", "connection", "cache-control", "pragma",
		"upgrade-insecure-requests", "dnt", "te", "priority",
		"sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
		"sec-ch-ua-mobile", "sec-ch-ua-platform":
		return headerParameterDelimiters.Contains(val)
	}
	return true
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

func isSuspiciousParamKeyBytes(k []byte) bool {
	if len(k) == 0 {
		return false
	}
	if reservedHTTPKey(k) {
		return true
	}
	return keyDelimiters.Contains(k)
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

// extractCookiePairs specializes semicolon-delimited Cookie pair framing on the
// hot path without URL-form plus/index tracking or a second orphan-header pass.
func extractCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int) (count int, orphanHdrInject bool) {
	screen := pb.regions != nil && pb.regions.screen
	for first := true; len(raw) > 0; first = false {
		for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\r' || raw[0] == '\n') {
			raw = raw[1:]
		}
		if len(raw) == 0 {
			break
		}
		var shape httpNameShape
		var prefixes uint16
		eq := 0
		for eq < len(raw) {
			c := raw[eq]
			if c == ';' || c == '=' {
				break
			}
			if prefixes&(keyWords|keyDelimiter) == 0 {
				s := httpKeySymbols[c]
				shape += s.shape
				prefixes = (prefixes<<1 | keyStarts) & s.positions
			}
			eq++
		}
		hasValue := eq < len(raw) && raw[eq] == '='
		end := eq
		var eventCandidate, boundEvent bool
		if hasValue {
			value := raw[eq+1:]
			scannedObj := false
			if screen && len(value) >= 24 && value[0] == '%' {
				if httpHasPrefixFold(value, "%7b%22") {
					n, _, candidate := encodedObjectEnd(value, ';')
					end = eq + 1 + n
					eventCandidate = candidate
					scannedObj = true
				} else if len(value) >= 40 && httpHasPrefixFold(value, "%257b%2522") {
					n, _, candidate := repeatedObjectEnd(value, ';')
					end = eq + 1 + n
					boundEvent = candidate
					scannedObj = true
				}
			}
			if !scannedObj {
				end = len(raw)
				if j := bytes.IndexByte(value, ';'); j >= 0 {
					end = eq + 1 + j
				}
			}
		}
		pair := raw[:end]
		if end < len(raw) {
			raw = raw[end+1:]
		} else {
			raw = nil
		}
		if len(pair) == 0 {
			continue
		}
		for len(pair) > 0 {
			last := pair[len(pair)-1]
			if last != ' ' && last != '\t' && last != '\r' && last != '\n' {
				break
			}
			pair = pair[:len(pair)-1]
		}
		if !hasValue || eq == 0 {
			if !first && !hasValue && len(pair) >= 8 && !orphanHdrInject && isOrphanCookieHeaderInjectSeg(pair) {
				orphanHdrInject = true
			}
			if screen && len(pair) > 0 {
				pb.current.terminalCommand = !first && !hasValue && orphanOperation(pair)
				pb.addBytes(LocCookie, "_raw", reqSliceString(reqBase, reqStr, pair), pair)
				pb.current.terminalCommand = false
				count++
			}
			continue
		}
		count++
		k, value := pair[:eq], pair[eq+1:]
		embed := pair
		suspicious := prefixes&(keyWords|keyDelimiter) != 0
		if !suspicious && !(len(k) >= 5 && (k[0] == '_' || k[0] == 'c' || k[0] == 'p' || k[0] == '@') && reservedHTTPKey(k)) {
			embed = value
		}
		if pb.regions != nil {
			if len(embed) > len(value) {
				pb.current.component = httpPair
			}
			pb.current.eventCandidate = eventCandidate
			pb.current.boundEvent = boundEvent
			name := reqSliceString(reqBase, reqStr, k)
			v := reqSliceString(reqBase, reqStr, value)
			pb.addBytes(LocCookie, name, v, embed)
			pb.current.eventCandidate = false
			pb.current.boundEvent = false
			pb.current.component = httpValueOnly
			if screen && len(embed) == len(value) && shape.identifier(len(k)) {
				pb.addIdentifier(LocCookie, name)
			}
			continue
		}
		over := pb.cookies >= limit
		if over && len(embed) == len(value) && isTrivialSafeCookieValue(value) {
			pb.stats.FilteredCookies++
			continue
		}
		over = pb.cookies >= limit+40
		pb.cookies++
		if over && !pb.reserveOverflow(LocCookie, len(k)+len(value), embed) {
			continue
		}
		name := reqSliceString(reqBase, reqStr, k)
		v := reqSliceString(reqBase, reqStr, value)
		if over {
			pb.addOverflow(LocCookie, name, v, embed)
			pb.current.formPlus = false
		} else {
			if len(embed) > len(value) {
				pb.current.component = httpPair
			}
			pb.current.eventCandidate = eventCandidate
			pb.current.boundEvent = boundEvent
			pb.addBytes(LocCookie, name, v, embed)
			pb.current.eventCandidate = false
			pb.current.boundEvent = false
			pb.current.component = httpValueOnly
		}
	}
	return count, orphanHdrInject
}

func isOrphanCookieHeaderInjectSeg(seg []byte) bool {
	if hk, hv, colon := takeOperand(seg, ':'); colon {
		hk = trimASCIISpaceBytes(hk)
		hv = trimASCIISpaceBytes(hv)
		return len(hv) > 0 && (httpEqualFold(hk, "host") || httpEqualFold(hk, "set-cookie") ||
			httpEqualFold(hk, "location") || httpEqualFold(hk, "transfer-encoding") || httpEqualFold(hk, "content-length"))
	}
	return false
}

// extractPairs walks each key while finding its boundary. Query and form
// separators have URL semantics. Cookies use semicolons and literal pluses.
func extractPairs(raw, reqBase []byte, reqStr string, loc ParamLocation, pb *httpParamBatch, limit int, textQuery bool) int {
	if loc == LocCookie {
		cnt, _ := extractCookiePairs(raw, reqBase, reqStr, pb, limit)
		return cnt
	}
	cookie := loc == LocCookie
	var indexes indexedParams
	track := !cookie && pb.regions != nil && pb.regions.screen && pb.regions.indexReplacement == 0
	sep := byte('&')
	if cookie {
		sep = ';'
	}
	count := 0
	for first := true; len(raw) > 0; first = false {
		if cookie {
			for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\r' || raw[0] == '\n') {
				raw = raw[1:]
			}
		}
		var key httpKeyState
		plus := false
		eq := 0
		for eq < len(raw) && raw[eq] != sep && raw[eq] != '=' {
			c := raw[eq]
			if c == '+' && !cookie {
				c = ' '
				plus = true
			}
			key.step(c)
			eq++
		}
		var observed segmentFlags
		hasValue := eq < len(raw) && raw[eq] == '='
		end := eq
		var eventCandidate, boundEvent, rooted bool
		if hasValue {
			value := raw[eq+1:]
			if len(value) >= 24 && value[0] == '%' && pb.regions != nil && pb.regions.screen && httpHasPrefixFold(value, "%7b%22") {
				n, valuePlus, candidate := encodedObjectEnd(value, sep)
				end = eq + 1 + n
				eventCandidate = candidate
				plus = plus || !cookie && valuePlus
			} else if len(value) >= 40 && value[0] == '%' && pb.regions != nil && pb.regions.screen && httpHasPrefixFold(value, "%257b%2522") {
				n, valuePlus, candidate := repeatedObjectEnd(value, sep)
				end = eq + 1 + n
				boundEvent = candidate
				plus = plus || !cookie && valuePlus
			} else if cookie || plus {
				end = len(raw)
				if j := bytes.IndexByte(raw[eq+1:], sep); j >= 0 {
					end = eq + 1 + j
				}
			} else {
				// Fold the URL-form plus substitution into the alphabet
				// used by semantic ranking, in the existing boundary walk.
				observed = segmentInspected
				end = eq + 1
				// A leading root separator is separate from the component.
				// Restore it to the field's flags after the same value walk.
				if track && end < len(raw) && raw[end] == '/' {
					rooted = true
					end++
				}
				if len(raw)-end >= 48 && raw[end] != '&' && raw[end+1] != '&' && raw[end+2] != '&' && raw[end+3] != '&' {
					n, seen := querySpan.Scan(raw[end:])
					end += n
					plus = segmentFlags(seen)&segmentPlus != 0
					observed |= segmentFlags(seen) &^ segmentPlus
				} else {
					for end < len(raw) && raw[end] != sep {
						c := raw[end]
						if c == '+' {
							plus = true
							c = ' '
						}
						observed |= segmentByte[c]
						end++
					}
				}
			}
		}
		bindingFlags := observed
		if rooted {
			observed |= segmentByte['/']
		}
		pair := raw[:end]
		if !hasValue || plus || end+1 == len(raw) {
			track = false
		}
		raw = raw[min(len(raw), end+1):]
		if len(pair) == 0 {
			continue
		}
		if cookie {
			pair = trimASCIISpaceBytes(pair)
			if !hasValue || eq == 0 {
				// Retain unkeyed fragments as a single cookie lane in
				// screening mode. Keep legacy pair extraction unchanged.
				if pb.regions != nil && pb.regions.screen && len(pair) > 0 {
					pb.current.terminalCommand = !first && !hasValue && orphanOperation(pair)
					pb.addBytes(LocCookie, "_raw", reqSliceString(reqBase, reqStr, pair), pair)
					pb.current.terminalCommand = false
					count++
				}
				continue
			}
		}
		count++
		var k []byte
		var projection bool
		value, embed := pair, pair
		if hasValue {
			k, value = pair[:eq], pair[eq+1:]
			if !cookie && eq >= 22 && len(pair)%4 == 0 &&
				(len(value) == 0 || (len(value) == 1 && value[0] == '=')) && isPurePaddedBase64Key(k) {
				hasValue, k, value, embed = false, nil, pair, pair
			} else {
				// An exact projection keyword is a name in APIs that accept
				// column lists. Keep both regions and do not mix the name into
				// the value. Compound or escaped keys retain the joint view.
				projection = key.suspicious() && !cookie && len(value) > 0 && pb.regions != nil && pb.regions.screen &&
					eq == 6 && key.prefixes&keySelectEnd != 0
				if projection || !key.suspicious() && !reservedHTTPKey(k) {
					embed = value
				}
			}
		}
		over := count > limit
		if pb.regions != nil {
			// Don't allocate a normalized copy of a rejected form value.
			if plus && pb.skipRegion(loc, len(embed)) {
				continue
			}
			over = false
		} else if cookie {
			over = pb.cookies >= limit
			if over && len(embed) == len(value) && isTrivialSafeCookieValue(value) {
				pb.stats.FilteredCookies++
				continue
			}
			over = pb.cookies >= limit+40
			pb.cookies++
		}
		if over && !pb.reserveOverflow(loc, len(k)+len(value), embed) {
			continue
		}
		name := "_raw"
		if hasValue {
			name = reqSliceString(reqBase, reqStr, k)
		}
		if plus {
			embed = pb.replacePlusBytes(embed)
		}
		v := reqSliceString(reqBase, reqStr, value)
		if over {
			pb.addOverflow(loc, name, v, embed)
			pb.current.formPlus = false
		} else {
			if hasValue && len(embed) > len(value) {
				pb.current.component = httpPair
			}
			pb.current.eventCandidate = eventCandidate
			pb.current.boundEvent = boundEvent
			if len(embed) == len(value) {
				pb.current.observed = observed
			}
			ordinal := len(pb.slots)
			pb.addBytes(loc, name, v, embed)
			if track {
				binding := name
				// Only a query in a whole declared text body owns an
				// introducer. Preserve the framed name for all other uses.
				if first && textQuery && len(binding) > 0 && binding[0] == '?' {
					binding = binding[1:]
				}
				track = indexes.record(&key, binding, pb, ordinal, bindingFlags, rooted)
			}
			pb.current.observed = 0
			pb.current.eventCandidate = false
			pb.current.boundEvent = false
			pb.current.formPlus = false
			pb.current.component = httpValueOnly
			if projection || pb.regions != nil && pb.regions.screen && hasValue && len(embed) == len(value) && key.shape.identifier(len(k)) {
				pb.addIdentifier(loc, name)
			}
		}
	}
	if track {
		pb.regions.indexReplacement = indexes.selectedReplacement()
	}
	return count
}

func isLegacyScannedTrustHeader(name string) bool {
	switch name {
	case "x-forwarded-for", "x-real-ip", "x-client-ip", "x-custom-ip-authorization",
		"true-client-ip", "x-original-url", "x-rewrite-url", "x-override-url":
		return true
	}
	return false
}

func hasOrphanCookieHeaderInject(v []byte) bool {
	rem := v
	first := true
	for len(rem) > 0 {
		seg, tail, more := takeOperand(rem, ';')
		seg = trimASCIISpaceBytes(seg)
		if !first && len(seg) >= 8 && bytes.IndexByte(seg, '=') < 0 {
			if hk, hv, colon := takeOperand(seg, ':'); colon {
				hk = trimASCIISpaceBytes(hk)
				hv = trimASCIISpaceBytes(hv)
				if len(hv) > 0 && (httpEqualFold(hk, "host") || httpEqualFold(hk, "set-cookie") ||
					httpEqualFold(hk, "location") || httpEqualFold(hk, "transfer-encoding") || httpEqualFold(hk, "content-length")) {
					return true
				}
			}
		}
		first = false
		if !more {
			break
		}
		rem = tail
	}
	return false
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

func findCrossLocationQueryFormConflict(pb *httpParamBatch) int {
	for bi := 0; bi < len(pb.slots); bi++ {
		bf := pb.slots[bi]
		if bf.loc != LocBody || len(bf.name) == 0 || bf.name[0] == '_' || len(bf.value) == 0 {
			continue
		}
		bn := []byte(bf.name)
		if !isHPPIdent(bn) || eqFoldASCII(bn, "role") || eqFoldASCII(bn, "admin") || eqFoldASCII(bn, "_method") {
			continue
		}
		for qi := 0; qi < bi; qi++ {
			qf := pb.slots[qi]
			if qf.loc == LocQuery && qf.name == bf.name && len(qf.value) > 0 && qf.value != bf.value {
				return bi + 1
			}
		}
	}
	return 0
}

func hasOrphanCookieShellCmd(v []byte) bool {
	rem := v
	first := true
	for len(rem) > 0 {
		seg, tail, more := takeOperand(rem, ';')
		seg = trimASCIISpaceBytes(seg)
		if !first && len(seg) >= 2 && len(seg) <= 8 && bytes.IndexByte(seg, '=') < 0 {
			if httpEqualFold(seg, "id") || httpEqualFold(seg, "whoami") || httpEqualFold(seg, "uname") {
				return true
			}
		}
		first = false
		if !more {
			break
		}
		rem = tail
	}
	return false
}

func isPurePaddedBase64Key(k []byte) bool {
	var kinds uint8
	for _, c := range k {
		switch {
		case c >= 'A' && c <= 'Z':
			kinds |= 1
		case c >= 'a' && c <= 'z':
			kinds |= 2
		case c >= '0' && c <= '9':
			kinds |= 4
		case c == '+' || c == '/' || c == '-' || c == '_':
		default:
			return false
		}
	}
	return kinds == 7
}

func isTrivialSafeCookieValue(v []byte) bool {
	if len(v) == 0 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == '+' || c == '/' || c == '=' || c == '~' {
			continue
		}
		return false
	}
	// Still inspect values containing potential traversal, scheme, or serialized object markers.
	if bytes.Contains(v, []byte("..")) || bytes.Contains(v, []byte("://")) || bytes.Contains(v, []byte("//")) ||
		bytes.Contains(v, []byte("gASV")) || bytes.Contains(v, []byte("rO0AB")) {
		return false
	}
	return true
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
	} else if isGRPCOrProtobufContentType(contentType) {
		pb.current.container = httpRPC
		if cnt, ok := dissectGRPCWebBody2x(body, contentType, pb, sketch, limit); ok {
			return cnt, 2
		}
	}
	isMultipart := strings.Contains(contentType, "multipart/") &&
		(strings.Contains(contentType, "multipart/form-data") ||
			strings.Contains(contentType, "multipart/mixed") ||
			strings.Contains(contentType, "multipart/related") ||
			strings.Contains(contentType, "multipart/alternative"))
	if !isMultipart && len(body) > 16 && body[0] == '-' && body[1] == '-' {
		isMultipart = pb.formHint
	}
	if isMultipart {
		pb.admitBulkBody(len(body), false)
		pb.current.container = httpMultipart
		if cnt, ok := dissectMultipartBody2x(body, rawCT, pb, sketch, limit); ok {
			if pb.regions != nil && pb.regions.screen && containsMIMEFoldASCII(body, "content-disposition: form-data;") {
				if mp := multipartDuplicateAuthorityProof(body); mp.family != "" {
					pb.wireIntegrity.recordFallback(wireAlertHPP, -1)
				}
			}
			return cnt, 2
		}
	}
	if strings.Contains(contentType, "application/graphql") && !strings.Contains(contentType, "json") {
		pb.admitBulkBody(len(body), false)
		pb.current.container = httpOpaque
		pb.addBytes(LocBody, "_body", pb.fieldString(body), body)
		extra := pb.dissectGraphQLDocument(body, false, max(0, limit-1))
		return 1 + extra, 2
	}
	isJSON := body[0] == '{' || body[0] == '['
	jsonType := strings.Contains(contentType, "json")
	var records jsonFormat
	if pb.regions != nil && pb.regions.screen {
		jsonType, records = jsonMedia(contentType)
		if isJSON && jsonType && records == jsonSingle {
			records = pb.regions.framing.containerFormat(contentType)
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
			pb.addBytes(LocBody, "_body", pb.fieldString(body), body)
			return 1, 1
		}
	}
	formType := strings.Contains(contentType, "x-www-form-urlencoded")
	pb.current.conflict = (isJSON && formType) || (jsonType && !isJSON && bytes.IndexByte(body, '=') >= 0)
	if isJSON || jsonType {
		pb.admitBulkBody(len(body), true)
		if r := pb.regions; r != nil && r.screen {
			// Classify the actual document. An enabled extension need not
			// have been used. Revoke RPC eligibility on the first extended
			// token or additional root while scanning the body.
			r.jsonRoot = jsonType && plainJSONMedia(contentType)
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
		cnt := extractPairs(form, reqBase, reqStr, LocBody, pb, limit, textQuery)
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
			multiFormSlots := cnt > 1
			longForm := len(form) >= 24
			var formHasPct, formHasSemi, formHasComma, formHasCRLF bool
			for _, c := range form {
				switch c {
				case '%':
					formHasPct = true
				case ';':
					formHasSemi = true
				case ',':
					formHasComma = true
				case '\n', '\r':
					formHasCRLF = true
				}
			}
			if multiFormSlots || longForm || formHasPct || formHasSemi || formHasComma {
				if !(!longForm && !formHasPct && !formHasSemi && !formHasCRLF && hppPlainDistinctAssignments(trimScalar(form), 0)) {
					if hp, overlong := hppRecordProof(form, true); overlong {
						pb.wireIntegrity.recordAlert(wireAlertSmuggling, fStart, LocBody)
					} else if hp.family != "" {
						if hp.family == ClassHTTPSmuggling {
							pb.wireIntegrity.recordAlert(wireAlertSmuggling, fStart, LocBody)
						} else {
							pb.wireIntegrity.recordFallback(wireAlertHPP, fStart)
						}
					}
				}
			}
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
	media, _, _ := strings.Cut(contentType, ";")
	whole := !pb.stats.Incomplete && (pb.regions != nil && pb.regions.screen || len(body) <= 512)
	pb.current.markdown = whole && strings.TrimSpace(media) == "text/markdown"
	pb.current.plainText = whole && plainTextDocument(contentType)
	if pb.regions != nil && pb.regions.screen {
		pb.admitBulkBody(len(body), false)
		// The screen borrows the same bytes submitted to the scanner.
		// The 512-byte display cap on owned legacy values must not make
		// a fully scanned opaque field appear to be truncated.
		pb.addBytes(LocBody, "_body", pb.fieldString(body), body)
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
		pb.addBytes(LocBody, "_body", reqSliceString(reqBase, reqStr, body[:minInt(len(body), 512)]), body)
	}
	pb.current.markdown, pb.current.plainText = false, false
	extraXML := 0
	if (pb.regions != nil && pb.regions.screen || strings.Contains(contentType, "xml")) &&
		(strings.Contains(contentType, "xml") || bytes.HasPrefix(body, []byte("<?xml")) || bytes.HasPrefix(body, []byte("<!DOCTYPE")) || bytes.HasPrefix(body, []byte("<soap"))) {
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
	var pendingKey []byte
	var incomplete bool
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
	extensions := records & (jsonSingleQuotes | jsonBareKeys)
	records &^= extensions
	var newline bool
	var arrayKeys [inlineJSONDepth][]byte
	arrays := arrayKeys[:]
	// A possible network report must have one nonempty entries array.
	// Validate delimiters as the normal leaf scanner advances. This
	// stricter check never changes extraction for other consumers.
	report := pb.regions != nil && pb.regions.screen && len(b) <= 16<<10
	var entries, policy bool
	var last byte
	depth := 0
	n := len(b)
	var lastKeyBytes []byte
	var lastKeyStr string
	hasLastKeyStr := false
	expectVal := false
	added := 0
	var maxKeyLen int
	var multiRoot, schemaOrDiffCue bool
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

	for i := 0; i < n; {
		c := b[i]
		if extensions != 0 && depth > 0 && !grammar.bad && !incomplete &&
			(c == '\'' && extensions&jsonSingleQuotes != 0 ||
				extensions&jsonBareKeys != 0 && grammar.state.WantsKey() && jsonKeyStart(c)) {
			// An extended literal invalidates standard envelopes.
			rpc.active = false
			if chat.active {
				pb.regions.ambiguousPrompt = true
			}
			report = false
			c = '"'
		}
		if (records == jsonLines || records == jsonInText) && depth == 0 && grammar.state.AfterValue() {
			if c > ' ' {
				bindScalars = false
				// An inferred multipart record must be one whole value.
				bindMembers = false
			}
			if c == '\n' || c == '\r' {
				newline = true
			} else if c > ' ' && newline {
				multiRoot = true
				report = false
				lastKeyBytes, hasLastKeyStr = nil, false
				newline = false
				if records == jsonInText && c != '{' && c != '[' {
					history.active = false
					// Text logs may interleave plain lines or prefixes
					// with JSON records. Keep that text independently.
					end := bytes.IndexAny(b[i:], "{\r\n")
					if end < 0 {
						end = n - i
					}
					plain := b[i : i+end]
					pb.current.container = httpOpaque
					pb.addBytes(LocBody, "_text", pb.fieldString(plain), plain)
					pb.current.container = httpJSON
					count++
					added++
					i += end
					newline = true
					continue
				}
				grammar.state = 0
				multiRoot = true
			}
		}
		switch c {
		case '{', '[':
			if strict {
				// This contract only applies to an outer body which
				// started with a container. Start a new scope only at a
				// complete root. Never reset a prior parse error, accept a
				// trailing scalar, or combine network reports across roots.
				if records == jsonContainers && depth == 0 && grammar.state.AfterValue() && !grammar.bad && !incomplete {
					pb.stats.JSONRecordBreaks++
					multiRoot = true
					rpc.active = false
					if chat.active {
						pb.regions.ambiguousPrompt = true
					}
					report = false
					pb.current = outer
					pb.current.container = httpJSON
					lastKeyBytes, lastKeyStr, hasLastKeyStr = nil, "", false
					grammar = jsonGrammar{}
				}
				if depth == inlineJSONDepth && len(stack) == inlineJSONDepth {
					stack = append(stack, make([]jsonScope, screenJSONDepth-inlineJSONDepth)...)
					arrays = append(arrays, make([][]byte, screenJSONDepth-inlineJSONDepth)...)
				}
				grammar.value(c)
				if history.active {
					history.member(depth, pendingKey, c, nil, len(pb.slots))
				}
				if rpc.active && depth == 1 {
					rpc.member(pendingKey, c, nil)
				}
				if c == '[' && depth < len(stack) {
					arrays[depth] = pendingKey
					if pendingKey == nil && depth > 0 && stack[depth-1].delimiter == '[' {
						arrays[depth] = arrays[depth-1]
					}
					lastKeyBytes, hasLastKeyStr = arrays[depth], false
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
					scope.parent = jsonParent(pb.current.parent, pendingKey, c)
					pb.current.parent = scope.parent
					pb.current.scope = i + 1
				}
			} else {
				if strict {
					pb.stats.mark(HTTPJSONDepthLimit)
				}
				incomplete = true
			}
			bindings.name = nil
			pendingKey = nil
			depth++
			pb.current.depth = depth
			if depth > maxDepth {
				maxDepth = depth
			}
			expectVal = (c == '[')
			i++
		case '}', ']':
			if strict {
				grammar.close(c)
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
				if depth < len(stack) && ((stack[depth].delimiter == '{') != (c == '}')) {
					incomplete = true
				}
				if depth > 0 && depth <= len(stack) {
					pb.current.parent = stack[depth-1].parent
					pb.current.scope = stack[depth-1].offset + 1
				} else {
					pb.current.parent = outer.parent
					pb.current.scope = outer.scope
				}
			} else {
				incomplete = true
			}
			if pendingKey != nil {
				incomplete = true
			}
			pendingKey = nil
			pb.current.depth = depth
			expectVal = false
			i++
		case ':':
			if strict {
				grammar.colon()
			}
			if report {
				report = last == 'k'
				last = ':'
			}
			expectVal = true
			i++
		case ',':
			if report {
				report = depth > 0 && last == 'v'
				last = ','
			}
			if pendingKey != nil {
				incomplete = true
			}
			pendingKey = nil
			expectVal = depth > 0 && depth <= len(stack) && stack[depth-1].delimiter == '['
			if strict {
				grammar.comma(depth, expectVal)
				if expectVal {
					lastKeyBytes, hasLastKeyStr = arrays[depth-1], false
				}
			}
			i++
		case '"':
			var strBytes []byte
			var next int
			quotedToken := b[i] == '"'
			if !quotedToken {
				grammar.observed = 0
				strBytes, next = grammar.readExtendedToken(b, i, &pb.stats)
			} else if strict {
				var entry *httpFieldMeta
				if report && last == ':' && (depth == 3 && string(pendingKey) == "url" ||
					policy && depth == 2 && string(pendingKey) == "original-policy") {
					entry = &pb.current
				}
				strBytes, next = grammar.readStringPlan(b, i, entry, policy, pb.regions.jsonBoundariesOnly)
			} else {
				strBytes, next = readJSONStringBytes(b, i)
			}
			if next-i != len(strBytes)+2 && (b[i] == '"' || b[i] == '\'') {
				incomplete = true
			}
			i = next
			j := i
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if report {
				pb.current.literal = false
				if j < n && b[j] == ':' {
					report = (last == '{' || last == ',') && len(strBytes) > 0 && (depth == 2) == policy
					last = 'k'
				} else {
					report = last == ':'
					last = 'v'
				}
			}
			if j < n && b[j] == ':' {
				if strict {
					grammar.key()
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
						members.keyAt(depth, strBytes, i-len(strBytes)-1)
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
				i = j
				lastKeyBytes = strBytes
				pendingKey = strBytes
				hasLastKeyStr = false
				keyForCheck := strBytes
				var unescKey, canonicalKey []byte
				if (strict && quotedToken && grammar.keyEscape) || (!(strict && quotedToken) && bytes.IndexByte(strBytes, '\\') >= 0) {
					if bindScalars && grammar.keyEscape && quotedToken {
						unescKey, _ = bindings.decodeName(strBytes, pb)
					} else {
						unescKey, _ = unescapeJSONRawSlice(strBytes, pb, 256)
					}
					canonicalKey = unescKey
					if len(unescKey) > 0 {
						// Also check Ghost-Bit JSON key cast (e.g. "\u4e40type" -> "@type", "\u4e24type" -> "$type")
						if hasGhostBitsCandidate(strBytes) {
							var castKey [64]byte
							cn := 0
							ghosted := false
							for _, r := range string(unescKey) {
								if cn >= len(castKey) {
									cn = 0
									break
								}
								if r >= 0x0100 && r <= 0xffff {
									low := byte(r & 0xff)
									if !isCastPrintableASCII(low) {
										cn = 0
										break
									}
									castKey[cn] = low
									cn++
									ghosted = true
								} else if r < 0x80 {
									castKey[cn] = byte(r)
									cn++
								} else {
									cn = 0
									break
								}
							}
							if ghosted && (string(castKey[:cn]) == "@type" || string(castKey[:cn]) == "$type" || string(castKey[:cn]) == "__proto__") {
								pb.stats.GhostBits |= HTTPGhostBitsBCELDeser
								dst := pb.allocScratch(cn)
								copy(dst, castKey[:cn])
								unescKey = dst
							}
						}
						keyForCheck = unescKey
					}
				}
				if bindScalars && quotedToken && !grammar.bad && !incomplete {
					bindings.key(strBytes, canonicalKey, &grammar)
				}
				var suspicious, identifier bool
				if strict {
					suspicious, identifier = screenJSONKey(keyForCheck)
				} else {
					if pb.regions == nil {
						sketch.addPrefixLowerBytes("JK:", keyForCheck)
					}
					suspicious = isSuspiciousParamKeyBytes(keyForCheck)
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
							pb.addOverflow(LocBody, keyStr, keyExpr, raw)
						}
					}
				}
			} else {
				if strict {
					grammar.value('v')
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
				pendingKey = nil
				if pb.views != nil && depth > 0 && depth <= len(stack) && stack[depth-1].delimiter == '[' {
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
					pb.addBytes(LocBody, k, reqSliceString(reqBase, reqStr, strBytes), strBytes)
					if bindScalars && quotedToken && depth > 0 && depth <= len(stack) && stack[depth-1].delimiter == '{' && len(pb.slots) == slot+1 {
						bindings.scalar(stack[depth-1].offset, &grammar, strBytes, true, slot)
					}
					if bindMembers && !grammar.bad && !incomplete && depth > 0 {
						bindMembers = len(pb.slots) == slot+1 && quotedToken && i >= len(strBytes)+2
						if bindMembers {
							members.valueAt(depth, b, i-len(strBytes)-2, i, true, slot)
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
					// Unpack GraphQL inline literal arguments & amplification flags when not inside business-variable index tracking
					if strict && (pb.regions == nil || pb.regions.business == nil) && depth > 0 && depth <= len(stack) &&
						stack[depth-1].delimiter == '[' && j < n && b[j] == ',' && added < limit && isLikelyJavaGadgetFQCN(strBytes) {
						// Check if next element in Jackson polymorphic 2-tuple ["pkg.Class", { ... }] is an object or array
						kNext := j + 1
						for kNext < n && (b[kNext] == ' ' || b[kNext] == '\t' || b[kNext] == '\r' || b[kNext] == '\n') {
							kNext++
						}
						if kNext < n && (b[kNext] == '{' || b[kNext] == '[') {
							tuple := pb.decodeSpace(len(strBytes) + 8)
							tuple = append(tuple, `["`...)
							tuple = append(tuple, strBytes...)
							tuple = append(tuple, `",{}`...)
							pb.addBytes(LocBody, "jackson@type", pb.fieldString(tuple), tuple)
							added++
							count++
						}
					}
					if strict && (pb.regions == nil || pb.regions.business == nil) && k == "query" && depth <= 2 && added < limit && looksLikeGraphQLQuery(strBytes) {
						gqlAdded := pb.dissectGraphQLDocument(strBytes, true, limit-added)
						added += gqlAdded
						count += gqlAdded
					}
				} else if pb.reserveOverflow(LocBody, len(lastKeyBytes)+len(strBytes), strBytes) {
					pb.addOverflow(LocBody, resolveLastKey("json_item"), reqSliceString(reqBase, reqStr, strBytes), strBytes)
				}
				expectVal = false
			}
		default:
			if (expectVal || strict && grammar.state == 0) && ((c >= '0' && c <= '9') || c == '-' || c == 't' || c == 'f' || c == 'n') {
				start := i
				if strict {
					i = grammar.readScalar(b, i)
					if grammar.realNumber && i-start >= 5 {
						schemaOrDiffCue = true
					}
				} else {
					for i < n && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] > ' ' {
						i++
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
				pendingKey = nil
				if pb.views != nil && depth > 0 && depth <= len(stack) && stack[depth-1].delimiter == '[' {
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
						pb.addBytes(LocBody, resolveLastKey("json_scalar"), reqSliceString(reqBase, reqStr, litBytes), litBytes)
						if bindScalars && depth > 0 && depth <= len(stack) && stack[depth-1].delimiter == '{' && len(pb.slots) == slot+1 {
							bindings.scalar(stack[depth-1].offset, &grammar, litBytes, false, slot)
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
						pb.addOverflow(LocBody, resolveLastKey("json_scalar"), reqSliceString(reqBase, reqStr, litBytes), litBytes)
					}
				}
				expectVal = false
			} else {
				if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
					report = false
					if strict {
						grammar.bad = true
						// Preserve otherwise unaccounted bytes once, up to
						// the next structural token. Never append a second
						// copy of a previously extracted sibling.
						end := jsonFragmentEnd(b, i)
						fragment := b[i:end]
						broken := pb.current.broken
						pb.current.broken = true
						pb.addBytes(LocBody, "_json_fragment", pb.fieldString(fragment), fragment)
						pb.current.broken = broken
						added++
						i = end
						continue
					}
				}
				i++
			}
		}
	}
	if strict && (grammar.bad || !grammar.state.AfterValue()) {
		pb.stats.mark(HTTPJSONFraming)
		report = false
	} else if rpc.complete() && depth == 0 && !incomplete && pendingKey == nil {
		pb.regions.jsonRPC = true
	}
	if bindScalars && bindings.replacement > 0 && !grammar.bad && grammar.state.AfterValue() && !incomplete &&
		depth == 0 && pendingKey == nil && len(pb.overflow) == overflowStart && extensions == 0 {
		pb.regions.memberReplacement, pb.regions.memberDecoded = bindings.replacement, bindings.decoded
		pb.regions.memberVisual = bindings.visual
	}
	completeMembers := bindMembers && !grammar.bad && grammar.state.AfterValue() && !incomplete &&
		depth == 0 && pendingKey == nil && len(pb.overflow) == overflowStart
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
	cleanStrictSingleRoot := strict && !grammar.bad && grammar.state.AfterValue() && !incomplete &&
		depth == 0 && pendingKey == nil && extensions == 0 && !multiRoot &&
		plainKeys && maxDepth < 12 && maxKeyLen < 1024 && !schemaOrDiffCue
	if !cleanStrictSingleRoot && (strict || records == jsonInText && pb.regions != nil && pb.regions.memberPart) &&
		pb.stats.Issues&HTTPJSONDepthLimit == 0 && pb.regions.members.proof.family == "" &&
		(outer.container != httpMultipart || pb.regions != nil && pb.regions.memberPart) {
		jp := jsonLargeStructuralProof(b)
		if jp.family == "" && strict {
			jp = jsonParserDifferential(b, true)
		}
		if jp.family == "" && records == jsonInText && pb.regions != nil && pb.regions.memberPart {
			jp = structuredArgument(b)
		}
		if jp.family != "" {
			if len(pb.slots) <= slotStart {
				pb.addBytes(LocBody, "_json", pb.fieldString(b[:minInt(len(b), 512)]), b)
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
	if history.active && history.root == 3 && history.lists&historyTransaction != 0 && history.lists&(historySpan|historyCrumb) != 0 && !grammar.bad && !incomplete && depth == 0 {
		pb.regions.historyReport = true
	}
	if report && entries {
		if policy {
			pb.regions.policyFramed = true
		} else {
			pb.regions.reportFramed = true
		}
	}
	if depth != 0 || incomplete || pendingKey != nil {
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
	pb.current = outer
	return count, maxDepth
}

// readJSONStringBytes locates the closing quote of a JSON string starting at b[startQuote] == '"'
// and returns the zero-copy raw interior slice b[startQuote+1 : endQuote] without allocating.
func readJSONStringBytes(b []byte, startQuote int) ([]byte, int) {
	start := startQuote + 1
	i := start
	for i < len(b) {
		c := b[i]
		if c == '"' {
			return b[start:i], i + 1
		}
		if c == '\\' {
			if i+1 < len(b) {
				i += 2
				continue
			}
			return b[start : i+1], len(b)
		}
		i++
	}
	return b[start:], len(b)
}

func poolParamVectors2x(params []ParamSlot, hb *[40]float32) [88]float32 {
	var maxAtk float32
	anomalous := 0
	bestIdx := 0
	bestRisk := float32(-1)

	for idx := range params {
		p := &params[idx]
		v2 := p.Vec2x
		var pvBuf PVec
		pv := &p.Vec
		if applyBoundedSuppressionSlice(v2[:88], p.Vec2x[:88], 88) {
			pvBuf = v2.ToPVec()
			pv = &pvBuf
		}
		pAtk := maxParamSlotAttack(&v2)
		var maxSupp float32
		if pv[DimPrimPromptInj] < 0.45 {
			for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
				if p.Vec2x[d] > maxSupp {
					maxSupp = p.Vec2x[d]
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
	copy(agg[:], params[bestIdx].Vec2x[:88])
	for idx := range params {
		p := &params[idx]
		var pSupp float32
		if p.Vec[DimPrimPromptInj] < 0.45 {
			for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
				if p.Vec2x[d] > pSupp {
					pSupp = p.Vec2x[d]
				}
			}
		}
		if pSupp >= 0.65 && p.Vec2x[Dim2xSubURLAuthorityRisk] < 0.75 && p.Vec2x[Dim2xSubOpenRedirect] < 0.75 {
			continue
		}
		for d := 16; d < 40; d++ {
			if p.Vec2x[d] > agg[d] {
				agg[d] = p.Vec2x[d]
			}
		}
		for d := 64; d < 76; d++ {
			if p.Vec2x[d] > agg[d] {
				agg[d] = p.Vec2x[d]
			}
		}
		for d := Dim2xMultiPrimConfirm; d <= Dim2xSubURLAuthorityRisk; d++ {
			if p.Vec2x[d] > agg[d] {
				agg[d] = p.Vec2x[d]
			}
		}
	}
	return agg
}

func parseStatusCode(statusLine []byte) int {
	sp := bytes.IndexByte(statusLine, ' ')
	if sp < 0 || sp+4 > len(statusLine) {
		return 0
	}
	rest := statusLine[sp+1:]
	for len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	if len(rest) < 3 || rest[0] < '0' || rest[0] > '9' || rest[1] < '0' || rest[1] > '9' || rest[2] < '0' || rest[2] > '9' {
		return 0
	}
	return int(rest[0]-'0')*100 + int(rest[1]-'0')*10 + int(rest[2]-'0')
}

func (f *httpFlowScratch) analyzeResponseBody2x(body []byte, respCT string, hb *[40]float32, sketch *httpTokenSketch) {
	if len(body) == 0 {
		return
	}
	sample := body
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	trim := trimASCIISpaceBytes(sample)
	if len(trim) == 0 {
		return
	}

	looksJSON := trim[0] == '{' || trim[0] == '['
	headTrim := trim[:minInt(len(trim), 256)]
	looksHTML := httpHasPrefixFold(trim, "<!doctype html") || httpHasPrefixFold(trim, "<html")

	hr := getRulesEngine().http()
	sc := f.response.scan(hr.respProg, sample, &f.batch.stats)
	sampleInsInto := sc.HasFlag(hr.insertInto)
	if end := int(sc.Reg(hr.firstHTML)); end > 0 && end <= cap(sample)-cap(trim)+len(headTrim) {
		looksHTML = true
	}

	if looksHTML || strings.Contains(respCT, "text/html") {
		hb[Dim2xHTTPRespIsHTML-88] = 1.0
		sketch.addStr("RT:html")
	} else if looksJSON || strings.Contains(respCT, "json") {
		hb[Dim2xHTTPRespIsJSON-88] = 1.0
		sketch.addStr("RT:json")
		extractResponseSchemaKeys(sample, sketch, 16)
	}

	// Bulk record dump / CSV / SQL dump signature
	dumpScore := float64(hb[Dim2xHTTPRespAmpDump-88])
	if strings.Contains(respCT, "text/csv") || strings.Contains(respCT, "application/sql") || sampleInsInto {
		dumpScore = math.Max(dumpScore, 0.92)
	}

	lineCount, commaLines, colonLines := 0, 0, 0
	pos := 0
	for {
		nl := bytes.IndexByte(sample[pos:], '\n')
		var ln []byte
		if nl < 0 {
			ln = sample[pos:]
		} else {
			ln = sample[pos : pos+nl]
		}
		if lineCount < 16 {
			commas := 0
			hasBrace := false
			for i := 0; i < len(ln); i++ {
				if ln[i] == ',' {
					commas++
				} else if ln[i] == '{' || ln[i] == '}' {
					hasBrace = true
					break
				}
			}
			if !hasBrace && commas >= 2 {
				commaLines++
			}
		}
		colons := 0
		for i := 0; i < len(ln); i++ {
			if ln[i] == ':' {
				colons++
				if colons >= 5 {
					colonLines++
					break
				}
			}
		}
		lineCount++
		if nl < 0 {
			break
		}
		pos += nl + 1
	}

	if lineCount >= 4 && commaLines >= 3 {
		dumpScore = math.Max(dumpScore, 0.88)
	}
	hb[Dim2xHTTPRespAmpDump-88] = clamp01(dumpScore)

	// Single-pass compiled minirehs C99 MVS scan for Stack/SQL, Secret, DirList, & Command Echo leaks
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
	if lineCount >= 4 && colonLines >= 3 {
		colonLineBonus = 0.45
	}
	hb[Dim2xHTTPEchoCmd-88] = clamp01(float64(echoHits)*0.55 + colonLineBonus)
}

func extractResponseSchemaKeys(sample []byte, sketch *httpTokenSketch, limit int) {
	added := 0
	for i := 0; i < len(sample) && added < limit; i++ {
		if sample[i] == '"' {
			keyBytes, next := readJSONStringBytes(sample, i)
			i = next
			j := i
			for j < len(sample) && sample[j] <= ' ' {
				j++
			}
			if j < len(sample) && sample[j] == ':' && len(keyBytes) <= 32 {
				sketch.addPrefixLowerBytes("RK:", keyBytes)
				added++
			}
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
