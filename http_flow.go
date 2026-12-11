package secvec

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

type httpParamBatch struct {
	wire       httpScanScratch
	slots      []ParamSlot
	rawSlices  [][]byte
	sliceStack [32][]byte
	arena      [2048]byte
	arenaUsed  int
}

func (b *httpParamBatch) init(slots []ParamSlot) {
	b.slots = slots
	if b.rawSlices == nil {
		b.rawSlices = b.sliceStack[:0]
	}
	b.rawSlices = b.rawSlices[:0]
	b.arenaUsed = 0
}

func (b *httpParamBatch) allocScratch(n int) []byte {
	if n <= 0 {
		return nil
	}
	if b.arenaUsed+n <= len(b.arena) {
		s := b.arena[b.arenaUsed : b.arenaUsed+n]
		b.arenaUsed += n
		return s
	}
	return make([]byte, n)
}

func (b *httpParamBatch) replacePlusBytes(src []byte) []byte {
	if bytes.IndexByte(src, '+') < 0 {
		return src
	}
	dst := b.allocScratch(len(src))
	for i := 0; i < len(src); i++ {
		if src[i] == '+' {
			dst[i] = ' '
		} else {
			dst[i] = src[i]
		}
	}
	return dst
}

func (b *httpParamBatch) addBytes(loc ParamLocation, name, valStr string, embedRaw []byte) {
	b.slots = append(b.slots, ParamSlot{
		Location: loc,
		Name:     name,
		Value:    valStr,
	})
	b.rawSlices = append(b.rawSlices, embedRaw)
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

func estimateRequestParamCap(rawQuery, body []byte) int {
	est := 2 // Room for User-Agent / common header
	if len(rawQuery) > 0 {
		q := bytes.Count(rawQuery, []byte("&")) + 1
		if q > 48 {
			q = 49
		}
		est += q
	}
	if len(body) > 0 {
		sample := body
		if len(sample) > 4096 {
			sample = sample[:4096]
		}
		if sample[0] == '{' || sample[0] == '[' {
			jc := bytes.Count(sample, []byte(":")) + 1
			if jc > 24 {
				jc = 25
			}
			est += jc
		} else {
			fc := bytes.Count(sample, []byte("&")) + 1
			if fc > 24 {
				fc = 25
			}
			est += fc
		}
	}
	if est > 64 {
		est = 64
	}
	return est
}

// FlowWorkspace owns a reusable HTTP dissection and its backing storage. Its zero
// value is ready for use. Set Meta before a call to include flow timing.
type FlowWorkspace struct {
	Meta    FlowMeta
	result  FlowDissection
	params  []ParamSlot
	request []byte
	scratch httpFlowScratch
}

// A Scratch belongs to its compiled program, including when switching backend views.
type httpScanScratch struct {
	program *ragel.Program
	scratch *ragel.Scratch
}

func (s *httpScanScratch) scan(prog *ragel.Program, data []byte) *ragel.Scratch {
	if s.program != prog {
		sc, err := prog.NewScratch()
		if err != nil {
			panic(err)
		}
		s.program, s.scratch = prog, sc
	}
	_, _ = prog.ScanStream(data, 0, ragel.StreamOptions{SkipLegacyMaterialize: true}, s.scratch)
	return s.scratch
}

type httpFlowScratch struct {
	path, ua, response httpScanScratch
	embed              embedBatchWorkspace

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
	if ws.result.Params != nil {
		ws.params = ws.result.Params
	}
	return &ws.result
}

// DissectHTTP parses rawReq and/or rawResp in pure Go (zero external deps),
// embeds extracted parameters serially into both PVec(64) and PVec2x(128),
// and produces the unified whole-flow PVec2x(128) where Vec2x.ToPVec() == AggPayloadVec.
func DissectHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowDissection {
	var fd FlowDissection
	sc := flowScratchPool.Get().(*httpFlowScratch)
	var reqStr string
	if len(rawReq) <= 4096 {
		reqStr = string(rawReq)
	}
	dissectHTTP(rawReq, rawResp, meta, reqStr, &fd, sc, nil, false)
	flowScratchPool.Put(sc)
	return fd
}

func dissectHTTP(rawReq, rawResp []byte, meta FlowMeta, reqStr string, fd *FlowDissection, sc *httpFlowScratch, params []ParamSlot, borrow bool) {
	var httpBlock [40]float32 // Maps directly onto PVec2x[88..127]
	var sketch httpTokenSketch

	if len(rawReq) > 0 || len(rawResp) > 0 {
		httpBlock[Dim2xHasHTTPCtx-88] = 1.0
	}

	var rawPathBytes []byte

	// ==================== 1. Parse HTTP Request ====================
	if len(rawReq) > 0 {
		head, body := splitHTTPHeadBody(rawReq)
		bodyTrim := trimASCIISpaceBytes(body)

		reqLine, remLines := nextHTTPLine(head)
		m, target := parseRequestLineBytes(reqLine)
		fd.Method = m
		httpBlock[Dim2xHTTPMethodRisk-88] = encodeMethodRisk(m)
		sketch.addPrefixStr("M:", m)

		rawPath, rawQuery := splitPathQueryBytes(target)
		rawPathBytes = rawPath
		fd.RawPath = reqSliceString(rawReq, reqStr, rawPath)

		var pathParamsBuf [8]pathParamPair
		sc.endpoint = append(sc.endpoint[:0], m...)
		sc.endpoint = append(sc.endpoint, ' ')
		endpoint, depth, dynCount, pathParams := normalizePathInto(rawPath, rawReq, reqStr, pathParamsBuf[:0], sc.endpoint)
		sc.endpoint = endpoint
		if borrow {
			fd.EndpointTemplate = unsafe.String(unsafe.SliceData(endpoint), len(endpoint))
		} else {
			fd.EndpointTemplate = string(endpoint)
		}
		sketch.addPrefixStr("P:", fd.EndpointTemplate[len(m)+1:])

		estCap := estimateRequestParamCap(rawQuery, bodyTrim) + len(pathParams)
		if estCap > 0 && (len(pathParams) > 0 || len(rawQuery) > 0 || len(bodyTrim) > 0 || bytes.IndexByte(remLines, ':') > 0) {
			if cap(params) < estCap {
				params = make([]ParamSlot, 0, estCap)
			}
			fd.Params = params
		}
		pBatch := &sc.batch
		pBatch.init(fd.Params)

		if depth > 0 {
			httpBlock[Dim2xHTTPPathDepth-88] = clamp01(float64(depth) / 8.0)
			httpBlock[Dim2xHTTPPathDynRatio-88] = clamp01(float64(dynCount) / float64(depth))
		}
		sc.scorePathSignals2x(rawPath, m, &httpBlock)

		for _, pp := range pathParams {
			pBatch.addBytes(LocPath, pp.name, pp.valStr, pp.rawVal)
		}

		if len(rawQuery) > 0 {
			_ = extractKVQuery2x(rawQuery, rawReq, reqStr, LocQuery, pBatch, 48)
		}

		// Request Headers
		hdrCount := 0
		hdrParamCount := 0
		var hdrOverflow strings.Builder
		hasAcceptLang, hasSecFetch := false, false
		hasCL, hasTE := false, false
		isChunkedReq := false
		var reqContentEncoding []byte
		clCount := 0
		wafBypassHdr := 0.0
		var uaBytes []byte
		isUpload := 0.0

		addHeaderParam := func(name string, valBytes []byte) {
			if hdrParamCount < 48 {
				pBatch.addBytes(LocHeader, name, reqSliceString(rawReq, reqStr, valBytes), valBytes)
				hdrParamCount++
			} else if hdrOverflow.Len() < 4096 || (len(valBytes) <= 1024 && bytes.IndexAny(valBytes, "<>'\"`${}();|/\\=%@") >= 0 && hdrOverflow.Len() < 8192) {
				if hdrOverflow.Len() > 0 {
					hdrOverflow.WriteByte('\n')
				}
				hdrOverflow.WriteString(name)
				hdrOverflow.WriteString(": ")
				hdrOverflow.Write(valBytes)
			}
		}

		var kLowStack [48]byte
		for len(remLines) > 0 {
			var ln []byte
			ln, remLines = nextHTTPLine(remLines)
			if len(ln) == 0 {
				continue
			}
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			hdrCount++
			kBytes := trimASCIISpaceBytes(ln[:colon])
			vBytes := trimASCIISpaceBytes(ln[colon+1:])
			sketch.addPrefixLowerBytes("H:", kBytes)

			var kLow []byte
			if len(kBytes) <= len(kLowStack) {
				kLow = kLowStack[:len(kBytes)]
				for i := 0; i < len(kBytes); i++ {
					kLow[i] = asciiLowerLUT[kBytes[i]]
				}
			} else {
				kLow = bytes.ToLower(kBytes)
			}

			switch string(kLow) {
			case "host":
				fd.Host = reqSliceString(rawReq, reqStr, vBytes)
				if bytes.IndexAny(vBytes, "'\"${}<>;/\\@") >= 0 {
					addHeaderParam("host", vBytes)
				}
			case "content-type":
				fd.ContentType = internLowerContentType(vBytes)
				if strings.Contains(fd.ContentType, "multipart/form-data") || strings.Contains(fd.ContentType, "octet-stream") {
					isUpload = 0.95
				}
				if isGRPCOrProtobufContentType(fd.ContentType) && httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.95 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.95
				}
				if bytes.IndexAny(vBytes, "<>'\"`${}()\\|%@") >= 0 {
					addHeaderParam("content-type", vBytes)
				}
			case "content-encoding":
				reqContentEncoding = vBytes
				if bytes.IndexAny(vBytes, "<>'\"`${}()\\|%@") >= 0 {
					addHeaderParam("content-encoding", vBytes)
				}
			case "x-signature", "x-hub-signature", "x-hub-signature-256", "x-stripe-signature", "x-webhook-token", "x-slack-signature":
				if httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.90 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.90
				}
			case "user-agent":
				uaBytes = vBytes
				addHeaderParam("user-agent", vBytes)
			case "accept-language":
				hasAcceptLang = true
				if bytes.IndexAny(vBytes, "<>'\"`${}()\\|%@") >= 0 {
					addHeaderParam("accept-language", vBytes)
				}
			case "sec-fetch-mode":
				hasSecFetch = true
				if bytes.IndexAny(vBytes, "<>'`${}()\\|%@") >= 0 {
					addHeaderParam("sec-fetch-mode", vBytes)
				}
			case "sec-ch-ua":
				hasSecFetch = true
				if bytes.IndexAny(vBytes, "<>'`${}()\\|%@") >= 0 {
					addHeaderParam("sec-ch-ua", vBytes)
				}
			case "authorization", "x-api-key", "x-auth-token":
				httpBlock[Dim2xHTTPHasAuth-88] = 1.0
				authVal := vBytes
				if len(authVal) > 7 && httpHasPrefixFold(authVal, "bearer ") {
					authVal = trimASCIISpaceBytes(authVal[7:])
				} else if len(authVal) > 6 && httpHasPrefixFold(authVal, "basic ") {
					authVal = trimASCIISpaceBytes(authVal[6:])
				}
				if len(authVal) > 0 {
					addHeaderParam(internAuthHeaderName(kLow), authVal)
				}
			case "cookie":
				if httpBlock[Dim2xHTTPHasAuth-88] < 0.8 {
					httpBlock[Dim2xHTTPHasAuth-88] = 0.8
				}
				extractCookies2x(vBytes, rawReq, reqStr, pBatch, 24)
			case "content-length":
				hasCL = true
				clCount++
				for ci := 0; ci < len(vBytes); ci++ {
					if vBytes[ci] < '0' || vBytes[ci] > '9' {
						if wafBypassHdr < 0.90 {
							wafBypassHdr = 0.90
						}
						addHeaderParam("content-length", vBytes)
						break
					}
				}
			case "transfer-encoding":
				hasTE = true
				if containsMIMEFoldASCII(vBytes, "chunked") {
					isChunkedReq = true
				}
				if bytes.IndexAny(vBytes, "<>'\"`${}()\\|%@") >= 0 {
					addHeaderParam("transfer-encoding", vBytes)
				}
			case "referer":
				addHeaderParam("referer", vBytes)
			case "origin":
				if !sc.isCleanBrowserOriginBytes(vBytes) {
					addHeaderParam("origin", vBytes)
				}
			case "x-original-url", "x-rewrite-url", "x-override-url":
				wafBypassHdr = 0.95
				addHeaderParam(string(kLow), vBytes)
			case "x-forwarded-for", "x-real-ip", "x-client-ip", "x-custom-ip-authorization", "true-client-ip":
				if containsMIMEFoldASCII(vBytes, "127.0.0.1") || containsMIMEFoldASCII(vBytes, "localhost") ||
					containsMIMEFoldASCII(vBytes, "::1") || containsMIMEFoldASCII(vBytes, "0.0.0.0") {
					if wafBypassHdr < 0.88 {
						wafBypassHdr = 0.88
					}
				}
				addHeaderParam(internIPHeaderName(kLow), vBytes)
			default:
				if len(vBytes) > 0 && isNonTrivialHeaderBytes(kLow, vBytes) {
					addHeaderParam(string(kLow), vBytes)
				}
			}
		}
		if hdrOverflow.Len() > 0 {
			ov := hdrOverflow.String()
			pBatch.addString(LocHeader, "_overflow", ov[:minInt(len(ov), 512)], ov)
		}
		sc.scoreUserAgent2xBytes(uaBytes, hasAcceptLang, hasSecFetch, hdrCount, &httpBlock)
		if (hasCL && hasTE) || clCount > 1 {
			wafBypassHdr = 1.0 // CL+TE or duplicate CL+CL HTTP Request Smuggling signature
		}

		// Protocol-layer body de-obfuscation (chunked -> gzip/deflate -> UTF-16/UTF-7), zero cost on plain HTTP.
		isBinaryRPC := isGRPCOrProtobufContentType(fd.ContentType)
		reqBody := body
		reqBodyDecoded := false
		if isChunkedReq && len(reqBody) > 0 {
			if dec, microChunks, ok := decodeChunkedHTTPBody(reqBody, maxDeobfuscatedHTTPBodyBytes); ok {
				reqBody = dec
				reqBodyDecoded = true
				if microChunks >= 4 && wafBypassHdr < 0.78 {
					wafBypassHdr = 0.78
				}
			}
		}
		if len(reqBody) >= 2 && (len(reqContentEncoding) > 0 ||
			(len(reqBody) >= 3 && reqBody[0] == 0x1f && reqBody[1] == 0x8b && reqBody[2] == 0x08) ||
			(reqBody[0] == 0x78 && (reqBody[1] == 0x01 || reqBody[1] == 0x5e || reqBody[1] == 0x9c || reqBody[1] == 0xda))) {
			if dec, ok := decompressHTTPBodyBounded(reqBody, reqContentEncoding, maxDeobfuscatedHTTPBodyBytes); ok {
				reqBody = dec
				reqBodyDecoded = true
			}
		}
		if len(reqBody) >= 4 && !isBinaryRPC {
			if dec, changed := normalizeBodyCharsetEvasion(reqBody, fd.ContentType, maxDeobfuscatedHTTPBodyBytes); changed {
				reqBody = dec
				reqBodyDecoded = true
			}
		}
		if reqBodyDecoded {
			if isBinaryRPC {
				bodyTrim = reqBody
			} else {
				bodyTrim = trimASCIISpaceBytes(reqBody)
			}
		} else if isBinaryRPC {
			bodyTrim = body
		}
		httpBlock[Dim2xHTTPWAFBypassHdr-88] = float32(wafBypassHdr)

		// Request Body
		if len(bodyTrim) > 0 {
			reqBaseForBody := rawReq
			reqStrForBody := reqStr
			if reqBodyDecoded {
				reqBaseForBody = nil
				reqStrForBody = ""
			}
			extractBodyParams2x(bodyTrim, reqBaseForBody, reqStrForBody, fd.ContentType, pBatch, &sketch, 24)
			sc.scoreBodySemanticSignals2x(bodyTrim, &httpBlock)
		}
		if float32(isUpload) > httpBlock[Dim2xHTTPIsUpload-88] {
			httpBlock[Dim2xHTTPIsUpload-88] = float32(isUpload)
		}
		fd.Params = pBatch.slots
		scoreParamKeySignals2x(fd.Params, &httpBlock)

		if nParams := len(fd.Params); nParams > 0 {
			vecs := embedPayload2xBatch(pBatch.rawSlices, SensitivityBalanced, sc.vecs, &sc.embed)
			sc.vecs = vecs
			for i := 0; i < nParams; i++ {
				fd.Params[i].Vec2x = vecs[i]
				fd.Params[i].Vec = vecs[i].ToPVec()
			}
		}
		clear(pBatch.rawSlices)
		clear(pBatch.sliceStack[:])
		pBatch.slots = nil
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
		head, body := splitHTTPHeadBody(rawResp)
		authChal := 0.0
		exportHdr := 0.0

		statusLine, remLines := nextHTTPLine(head)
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
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			kBytes := trimASCIISpaceBytes(ln[:colon])
			vBytes := trimASCIISpaceBytes(ln[colon+1:])
			sketch.addPrefixLowerBytes("RH:", kBytes)

			var kLow []byte
			if len(kBytes) <= len(kLowStack) {
				kLow = kLowStack[:len(kBytes)]
				for i := 0; i < len(kBytes); i++ {
					kLow[i] = asciiLowerLUT[kBytes[i]]
				}
			} else {
				kLow = bytes.ToLower(kBytes)
			}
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
		if isChunkedResp && len(respBody) > 0 {
			if dec, _, ok := decodeChunkedHTTPBody(respBody, maxDeobfuscatedHTTPBodyBytes); ok {
				respBody = dec
			}
		}
		if len(respBody) >= 2 && (len(respContentEncoding) > 0 || (len(respBody) >= 3 && respBody[0] == 0x1f && respBody[1] == 0x8b && respBody[2] == 0x08)) {
			if dec, ok := decompressHTTPBodyBounded(respBody, respContentEncoding, maxDeobfuscatedHTTPBodyBytes); ok {
				respBody = dec
			}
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

func maxParamSlotAttack(v2 *PVec2x) float32 {
	var pAtk float32
	for d := 24; d < 40; d++ {
		if v2[d] > pAtk {
			pAtk = v2[d]
		}
	}
	for d := 64; d < 76; d++ {
		if v2[d] > pAtk {
			pAtk = v2[d]
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v2[d] > pAtk {
			pAtk = v2[d]
		}
	}
	return pAtk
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

func parseRequestLineBytes(line []byte) (method string, target []byte) {
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 <= 0 {
		return "GET", line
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
		return method, rest[:sp2]
	}
	return method, rest
}

func (f *httpFlowScratch) isCleanBrowserOriginBytes(val []byte) bool {
	s := trimASCIISpaceBytes(val)
	if len(s) == 0 || (len(s) == 4 && httpHasPrefixFold(s, "null")) {
		return true
	}
	if len(s) > 160 || bytes.IndexAny(s, " \t\r\n'\"<>`${};|\\@%?#") >= 0 {
		return false
	}
	var hostPort []byte
	switch {
	case httpHasPrefixFold(s, "https://"):
		hostPort = s[8:]
	case httpHasPrefixFold(s, "http://"):
		hostPort = s[7:]
	default:
		return false
	}
	if len(hostPort) == 0 || bytes.IndexByte(hostPort, '/') >= 0 {
		return false
	}
	if httpHasPrefixFold(hostPort, "0x") || bytes.HasPrefix(hostPort, []byte("0177")) {
		return false
	}
	eng := getRulesEngine()
	tsc := f.batch.wire.scan(eng.httpWireProg, hostPort)
	bad := tsc.HasFlag(eng.httpWireFlags.hostSSRFOrOAST)
	if bad {
		return false
	}
	return true
}

var slashOnlyPath = []byte{'/'}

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
					if sl := bytes.IndexByte(rest, '/'); sl >= 0 {
						target = rest[sl:]
					} else if q := bytes.IndexByte(rest, '?'); q >= 0 {
						return slashOnlyPath, rest[q+1:]
					} else {
						return slashOnlyPath, nil
					}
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

type pathParamPair struct {
	name   string
	valStr string
	rawVal []byte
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

func normalizePathInto(rawPath, reqBase []byte, reqStr string, dst []pathParamPair, tplBuf []byte) (endpoint []byte, depth, dynCount int, dynParams []pathParamPair) {
	if len(rawPath) == 0 || (len(rawPath) == 1 && rawPath[0] == '/') {
		return append(tplBuf, '/'), 0, 0, nil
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
		return append(tplBuf, '/'), 0, 0, nil
	}

	prefixLen := len(tplBuf)
	dynParams = dst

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
		if hasMoreSegs && isEmbeddedURLSchemeSeg(seg) {
			emb := rawPath[segStart:]
			depth++
			dynCount++
			tplBuf = append(tplBuf, "/{suspect}"...)
			dynParams = append(dynParams, pathParamPair{
				name:   pathIndexName(curIdx),
				valStr: reqSliceString(reqBase, reqStr, emb),
				rawVal: emb,
			})
			break
		}

		depth++
		switch {
		case isAllDigitsBytes(seg):
			tplBuf = append(tplBuf, "/{int}"...)
			dynCount++
			dynParams = append(dynParams, pathParamPair{
				name:   pathIndexName(curIdx),
				valStr: reqSliceString(reqBase, reqStr, seg),
				rawVal: seg,
			})
		case isUUIDSegBytes(seg):
			tplBuf = append(tplBuf, "/{uuid}"...)
			dynCount++
			dynParams = append(dynParams, pathParamPair{
				name:   pathIndexName(curIdx),
				valStr: reqSliceString(reqBase, reqStr, seg),
				rawVal: seg,
			})
		case len(seg) >= 16 && isAllHexBytes(seg):
			tplBuf = append(tplBuf, "/{hex}"...)
			dynCount++
			dynParams = append(dynParams, pathParamPair{
				name:   pathIndexName(curIdx),
				valStr: reqSliceString(reqBase, reqStr, seg),
				rawVal: seg,
			})
		case bytes.IndexAny(seg, "'\"<>()${};|%") >= 0 || (len(seg) == 2 && seg[0] == '.' && seg[1] == '.') || isEmbeddedHostAuthoritySeg(seg):
			tplBuf = append(tplBuf, "/{suspect}"...)
			dynCount++
			dynParams = append(dynParams, pathParamPair{
				name:   pathIndexName(curIdx),
				valStr: reqSliceString(reqBase, reqStr, seg),
				rawVal: seg,
			})
		default:
			tplBuf = append(tplBuf, '/')
			if hasHighByteSlice(seg) {
				tplBuf = append(tplBuf, strings.ToLower(string(seg))...)
			} else {
				for i := 0; i < len(seg); i++ {
					tplBuf = append(tplBuf, asciiLowerLUT[seg[i]])
				}
			}
		}
	}
	if len(tplBuf) == prefixLen {
		return append(tplBuf, '/'), depth, dynCount, dynParams
	}
	if isSensitiveURIPath(rawPath) {
		dynParams = append(dynParams, pathParamPair{
			name:   "_uri_path",
			valStr: reqSliceString(reqBase, reqStr, rawPath),
			rawVal: rawPath,
		})
	}
	return tplBuf, depth, dynCount, dynParams
}

var (
	wellKnownSegPrefix    = []byte("well-known")
	sensitivePathSuffixes = [][]byte{
		[]byte(".env"), []byte(".bak"), []byte(".swp"), []byte(".old"), []byte(".save"),
		[]byte(".pem"), []byte(".key"), []byte(".tfvars"), []byte(".tfvars.json"),
		[]byte(".sql"), []byte(".sql.gz"), []byte(".sql.zip"), []byte(".sqlite"), []byte("~"),
	}
	sensitivePathSubstrings = [][]byte{
		[]byte("wp-config"), []byte("web.config"), []byte("id_rsa"), []byte("id_ed25519"),
		[]byte("id_dsa"), []byte("authorized_keys"), []byte("credentials.json"),
		[]byte("accesstokens.json"), []byte("client_secret"), []byte("aws-secret"),
		[]byte("aws.env."), []byte("_.env."), []byte("/.env"), []byte("/%2eenv"), []byte("/.%2e"),
		[]byte("secrets.yml"), []byte("database.yml"), []byte("databases.yml"), []byte("parameters.yml"),
		[]byte("laravel.log"), []byte("debug.log"), []byte("error.log"), []byte("v2/_catalog"),
		[]byte("boaform/"), []byte("actuator/"), []byte("telescope/"), []byte("invokefunction"),
		[]byte("etc/passwd"), []byte("etc/shadow"), []byte("etc/env.php"), []byte("etc/local.xml"),
		[]byte("proc/self"), []byte("web-inf/"), []byte("meta-inf/"), []byte("phpinfo"), []byte("settings.php"),
	}
)

// isSensitiveURIPath reports whether rawPath targets a hidden dotfile (excluding RFC 8615
// /.well-known/*), backup/key/credential file, or known high-risk exploit endpoint that may
// lack traversal metacharacters or have been collapsed into /{suspect}. Strictly zero-allocation
// for paths <= 256 bytes (stack-lowercased).
func isSensitiveURIPath(rawPath []byte) bool {
	var stackLower [256]byte
	n := len(rawPath)
	if n > len(stackLower) {
		n = len(stackLower)
	}
	for i := 0; i < n; i++ {
		stackLower[i] = asciiLowerLUT[rawPath[i]]
	}
	p := stackLower[:n]

	// 1. Any dot-prefixed path segment ("/.") other than "/.well-known".
	for i := 0; i+1 < len(p); i++ {
		if p[i] == '/' && p[i+1] == '.' {
			rest := p[i+2:]
			if bytes.HasPrefix(rest, wellKnownSegPrefix) && (len(rest) == len(wellKnownSegPrefix) || rest[len(wellKnownSegPrefix)] == '/') {
				continue
			}
			return true
		}
	}
	// 2. High-risk secret, key, backup, and unauthenticated exploit path markers/suffixes.
	for _, suf := range sensitivePathSuffixes {
		if bytes.HasSuffix(p, suf) {
			return true
		}
	}
	for _, sub := range sensitivePathSubstrings {
		if bytes.Contains(p, sub) {
			return true
		}
	}
	return false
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

func isAllDigitsBytes(s []byte) bool {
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

func (f *httpFlowScratch) scorePathSignals2x(rawPath []byte, method string, hb *[40]float32) {
	if len(rawPath) == 0 {
		return
	}
	eng := getRulesEngine()
	sc := f.path.scan(eng.httpPathProg, rawPath)
	if sc.HasFlag(eng.pathFlags.staticExt) {
		hb[Dim2xHTTPIsStaticExt-88] = 1.0
	}
	if sc.HasFlag(eng.pathFlags.authLogin) {
		hb[Dim2xHTTPIsAuthLogin-88] = 0.95
	}
	if sc.HasFlag(eng.pathFlags.bulkExport) {
		hb[Dim2xHTTPIsBulkExport-88] = 0.95
	}
	if (method == "POST" || method == "PUT") && sc.HasFlag(eng.pathFlags.upload) {
		hb[Dim2xHTTPIsUpload-88] = 0.85
	}
	if sc.HasFlag(eng.pathFlags.webhookRPC) {
		hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
	}
	if sc.HasFlag(eng.pathFlags.admin) {
		if hb[Dim2xHTTPIsAuthLogin-88] >= 0.9 || hb[Dim2xHTTPIsBulkExport-88] >= 0.9 {
			hb[Dim2xHTTPIsAdmin-88] = 0.35
		} else {
			hb[Dim2xHTTPIsAdmin-88] = 0.92
		}
	}
	if sc.HasFlag(eng.pathFlags.debugProbe) {
		hb[Dim2xHTTPDebugProbe-88] = 0.95
		if hb[Dim2xHTTPIsAdmin-88] > 0.30 {
			hb[Dim2xHTTPIsAdmin-88] = 0.25
		}
	} else if sc.HasFlag(eng.pathFlags.debugMetrics) {
		hb[Dim2xHTTPDebugProbe-88] = 0.22
	}
}

func (f *httpFlowScratch) scoreBodySemanticSignals2x(bodyTrim []byte, hb *[40]float32) {
	sample := bodyTrim
	if len(sample) > 2048 {
		sample = sample[:2048]
	}
	eng := getRulesEngine()
	tsc := f.batch.wire.scan(eng.httpWireProg, sample)
	isUpload := tsc.HasFlag(eng.httpWireFlags.bodyFormDisp) && tsc.HasFlag(eng.httpWireFlags.bodyFilename)
	isRPC := tsc.HasFlag(eng.httpWireFlags.bodyRPCQuery) || (len(sample) > 2 && sample[0] == '[' && tsc.HasFlag(eng.httpWireFlags.bodyQueryKey))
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
	if bytes.IndexAny(val, "<>'\"`${}();|\\=%@") >= 0 {
		return string(kLow) != "accept" || !isAcceptNegotiation(val)
	}
	if len(kLow) >= 2 && kLow[0] == 'x' && kLow[1] == '-' {
		return true
	}
	switch string(kLow) {
	case "accept", "accept-encoding", "connection", "cache-control", "pragma",
		"upgrade-insecure-requests", "dnt", "te", "priority",
		"sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
		"sec-ch-ua-mobile", "sec-ch-ua-platform":
		return false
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
	if k[0] == '$' {
		return true
	}
	switch string(k) {
	case "__proto__", "__type", "constructor", "prototype", "@type":
		return true
	}
	return bytes.IndexAny(k, "<>'\"`${}();|\\") >= 0
}

func (pb *httpParamBatch) isSuspiciousQueryKeyBytes(k []byte) bool {
	if isSuspiciousParamKeyBytes(k) {
		return true
	}
	if bytes.IndexAny(k, " \t/%=") >= 0 {
		return true
	}
	eng := getRulesEngine()
	tsc := pb.wire.scan(eng.httpWireProg, k)
	hit := tsc.HasFlag(eng.httpWireFlags.sqlKeyOrDotDot)
	return hit
}

func hasSuspiciousOverflowBytes(b []byte) bool {
	for _, c := range b {
		switch c {
		case '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '/', '\\', '%':
			return true
		}
	}
	eng := getRulesEngine()
	tsc := eng.scanHTTPWireFlags(b)
	hit := tsc.HasFlag(eng.httpWireFlags.protoPollute)
	eng.releaseHTTPWireScratch(tsc)
	return hit
}

func hasSuspiciousQueryKeyBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if b[0] == '$' {
		return true
	}
	for _, c := range b {
		switch c {
		case '[', '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '\\', '/', '%':
			return true
		}
	}
	return bytes.Equal(b, []byte("__proto__")) || bytes.Equal(b, []byte("constructor")) || bytes.Equal(b, []byte("prototype")) || bytes.Equal(b, []byte("@type"))
}

func writePlusAsSpace(dst *strings.Builder, b []byte) {
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '+' {
			if i > start {
				dst.Write(b[start:i])
			}
			dst.WriteByte(' ')
			start = i + 1
		}
	}
	if start < len(b) {
		dst.Write(b[start:])
	}
}

func extractKVQuery2x(raw, reqBase []byte, reqStr string, loc ParamLocation, pb *httpParamBatch, limit int) int {
	cnt := 0
	added := 0
	n := len(raw)
	var overflow strings.Builder
	start := 0
	for i := 0; i <= n; i++ {
		if i < n && raw[i] != '&' {
			continue
		}
		p := raw[start:i]
		start = i + 1
		if len(p) == 0 {
			continue
		}
		cnt++
		eq := bytes.IndexByte(p, '=')
		if added < limit {
			var kBytes, vBytes []byte
			var kStr, vStr string
			if eq >= 0 {
				kBytes = p[:eq]
				vBytes = p[eq+1:]
				kStr = reqSliceString(reqBase, reqStr, kBytes)
				vStr = reqSliceString(reqBase, reqStr, vBytes)
			} else {
				kStr = "_raw"
				vBytes = p
				vStr = reqSliceString(reqBase, reqStr, vBytes)
			}
			vClean := pb.replacePlusBytes(vBytes)
			if eq >= 0 {
				kClean := pb.replacePlusBytes(kBytes)
				if pb.isSuspiciousQueryKeyBytes(kClean) {
					kv := pb.allocScratch(len(kClean) + 1 + len(vClean))
					w := copy(kv, kClean)
					kv[w] = '='
					copy(kv[w+1:], vClean)
					pb.addBytes(loc, kStr, vStr, kv)
					added++
					continue
				}
			}
			pb.addBytes(loc, kStr, vStr, vClean)
			added++
		} else {
			var valSlice []byte
			if eq >= 0 && !hasSuspiciousQueryKeyBytes(p[:eq]) {
				valSlice = p[eq+1:]
			} else {
				valSlice = p
			}
			if len(valSlice) == 0 {
				continue
			}
			if overflow.Len()+len(valSlice) <= 4096 {
				if overflow.Len() > 0 {
					overflow.WriteByte('&')
				}
				writePlusAsSpace(&overflow, valSlice)
			} else if overflow.Len() < 8192 && len(valSlice) <= 1024 && hasSuspiciousOverflowBytes(valSlice) {
				if overflow.Len() > 0 {
					overflow.WriteByte('&')
				}
				writePlusAsSpace(&overflow, valSlice)
			}
		}
	}
	if overflow.Len() > 0 {
		ov := overflow.String()
		pb.addString(loc, "_overflow", ov[:minInt(len(ov), 512)], ov)
	}
	return cnt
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

func extractCookies2x(cookieHdr, reqBase []byte, reqStr string, pb *httpParamBatch, limit int) {
	added := 0
	extraAdded := 0
	const maxExtraIndividual = 40
	n := len(cookieHdr)
	start := 0
	var overflow strings.Builder
	for i := 0; i <= n; i++ {
		if i < n && cookieHdr[i] != ';' {
			continue
		}
		p := trimASCIISpaceBytes(cookieHdr[start:i])
		start = i + 1
		eq := bytes.IndexByte(p, '=')
		if eq <= 0 {
			continue
		}
		kBytes := p[:eq]
		vBytes := p[eq+1:]
		keySusp := pb.isSuspiciousQueryKeyBytes(kBytes)
		if added < limit || (extraAdded < maxExtraIndividual && (keySusp || !isTrivialSafeCookieValue(vBytes))) {
			embedSlice := vBytes
			if keySusp {
				embedSlice = p
			}
			pb.addBytes(LocCookie, reqSliceString(reqBase, reqStr, kBytes), reqSliceString(reqBase, reqStr, vBytes), embedSlice)
			if added < limit {
				added++
			} else {
				extraAdded++
			}
		} else if keySusp || !isTrivialSafeCookieValue(vBytes) {
			if overflow.Len() < 4096 || (len(vBytes) <= 1024 && (bytes.IndexAny(kBytes, "<>'\"`${}();|/\\=%") >= 0 || bytes.IndexAny(vBytes, "<>'\"`${}();|/\\=%") >= 0) && overflow.Len() < 8192) {
				if overflow.Len() > 0 {
					overflow.WriteByte(' ')
				}
				if keySusp {
					overflow.Write(kBytes)
					overflow.WriteByte('=')
				}
				overflow.Write(vBytes)
			}
		}
	}
	if overflow.Len() > 0 {
		ov := overflow.String()
		pb.addString(LocCookie, "_overflow", ov[:minInt(len(ov), 512)], ov)
	}
}

func (f *httpFlowScratch) scoreUserAgent2xBytes(ua []byte, hasAcceptLang, hasSecFetch bool, hdrCount int, hb *[40]float32) {
	if len(ua) == 0 {
		hb[Dim2xHTTPScannerUA-88] = 0.70
		return
	}
	eng := getRulesEngine()
	sc := f.ua.scan(eng.httpUAProg, ua)
	switch {
	case sc.HasFlag(eng.uaFlags.scannerTool):
		hb[Dim2xHTTPScannerUA-88] = 1.00
	case sc.HasFlag(eng.uaFlags.aiOrCLIAgent):
		hb[Dim2xHTTPScannerUA-88] = 0.76
	case sc.HasFlag(eng.uaFlags.sdkClient):
		hb[Dim2xHTTPScannerUA-88] = 0.18
	case sc.HasFlag(eng.uaFlags.mozilla5) && sc.HasFlag(eng.uaFlags.browserEngine):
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

func extractBodyParams2x(body, reqBase []byte, reqStr, contentType string, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (count, maxDepth int) {
	if len(body) == 0 {
		return 0, 0
	}
	if isGRPCOrProtobufContentType(contentType) {
		if cnt, ok := dissectGRPCWebBody2x(body, contentType, pb, sketch, limit); ok {
			return cnt, 2
		}
	}
	isMultipart := strings.Contains(contentType, "multipart/form-data")
	if !isMultipart && len(body) > 16 && body[0] == '-' && body[1] == '-' {
		eng := getRulesEngine()
		tsc := pb.wire.scan(eng.httpWireProg, body[:minInt(len(body), 512)])
		isMultipart = tsc.HasFlag(eng.httpWireFlags.bodyDispHdr)
	}
	if isMultipart {
		if cnt, ok := dissectMultipartBody2x(body, contentType, pb, sketch, limit); ok {
			return cnt, 2
		}
	}
	if (body[0] == '{' || body[0] == '[') || strings.Contains(contentType, "json") {
		return scanJSONLeaves2x(body, reqBase, reqStr, pb, sketch, limit)
	}
	if strings.Contains(contentType, "x-www-form-urlencoded") || (bytes.IndexByte(body, '=') >= 0 && bytes.IndexAny(body, "<>\n") < 0) {
		cnt := extractKVQuery2x(body, reqBase, reqStr, LocBody, pb, limit)
		return cnt, 1
	}
	pb.addBytes(LocBody, "_body", reqSliceString(reqBase, reqStr, body[:minInt(len(body), 512)]), body)
	depth := bytes.Count(body[:minInt(len(body), 1024)], []byte("<")) / 2
	if depth > 6 {
		depth = 6
	}
	return 1, depth
}

func scanJSONLeaves2x(b, reqBase []byte, reqStr string, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (count, maxDepth int) {
	depth := 0
	n := len(b)
	var lastKeyBytes []byte
	var lastKeyStr string
	hasLastKeyStr := false
	expectVal := false
	added := 0
	var overflow strings.Builder

	appendOverflowBytes := func(s []byte) {
		if len(s) == 0 {
			return
		}
		if overflow.Len()+len(s) <= 4096 {
			if overflow.Len() > 0 {
				overflow.WriteByte(' ')
			}
			overflow.Write(s)
		} else if len(s) <= 1024 && (isSuspiciousParamKeyBytes(s) || bytes.IndexAny(s, "<>'\"`${}();|/\\=%") >= 0) {
			if overflow.Len() < 8192 {
				overflow.WriteByte(' ')
				overflow.Write(s)
			}
		}
	}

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
		switch c {
		case '{', '[':
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
			expectVal = (c == '[')
			i++
		case '}', ']':
			if depth > 0 {
				depth--
			}
			expectVal = false
			i++
		case ':':
			expectVal = true
			i++
		case ',':
			expectVal = false
			i++
		case '"':
			strBytes, next := readJSONStringBytes(b, i)
			i = next
			j := i
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j < n && b[j] == ':' {
				lastKeyBytes = strBytes
				hasLastKeyStr = false
				sketch.addPrefixLowerBytes("JK:", strBytes)
				if isSuspiciousParamKeyBytes(strBytes) {
					keyStr := resolveLastKey("")
					if keyStr == "@type" {
						// In JSON-LD (@context + schema.org/w3.org), "@type":"Product"/"WebSite" is benign;
						// only emit "@type": as a standalone gadget cue when it is not a JSON-LD object
						// or when the value itself looks like a class/gadget path (handled on value visit).
						if bytes.Contains(b, []byte(`"@context"`)) && (containsMIMEFoldASCII(b, "schema.org") || containsMIMEFoldASCII(b, "w3.org/ns/")) {
							continue
						}
					}
					keyExpr := `"` + keyStr + `":`
					if keyStr == "__proto__" || keyStr == "constructor" || keyStr == "prototype" {
						keyExpr = `{"` + keyStr + `":{"polluted":1}}`
					}
					if added < limit {
						pb.addString(LocBody, keyStr, keyExpr, keyExpr)
						added++
					} else {
						appendOverflowBytes([]byte(keyExpr))
					}
				}
			} else {
				count++
				if added < limit {
					k := resolveLastKey("json_item")
					pb.addBytes(LocBody, k, reqSliceString(reqBase, reqStr, strBytes), strBytes)
					added++
				} else {
					appendOverflowBytes(strBytes)
				}
				expectVal = false
			}
		default:
			if expectVal && ((c >= '0' && c <= '9') || c == '-' || c == 't' || c == 'f' || c == 'n') {
				start := i
				for i < n && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] > ' ' {
					i++
				}
				litBytes := b[start:i]
				count++
				if added < limit && !(len(litBytes) == 4 && litBytes[0] == 'n' && litBytes[1] == 'u' && litBytes[2] == 'l' && litBytes[3] == 'l') {
					k := resolveLastKey("json_scalar")
					pb.addBytes(LocBody, k, reqSliceString(reqBase, reqStr, litBytes), litBytes)
					added++
				}
				expectVal = false
			} else {
				i++
			}
		}
	}
	if overflow.Len() > 0 {
		ov := overflow.String()
		pb.addString(LocBody, "_overflow", ov[:minInt(len(ov), 512)], ov)
	}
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
		pv := &p.Vec
		pAtk := maxParamSlotAttack(&p.Vec2x)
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

	eng := getRulesEngine()
	var sampleInsInto bool
	if len(sample) > 0 {
		sc := f.batch.wire.scan(eng.httpWireProg, sample)
		sampleInsInto = sc.HasFlag(eng.httpWireFlags.sqlInsertInto)
		if !looksHTML && sc.HasFlag(eng.httpWireFlags.htmlHeadOrBody) {
			scHead := f.batch.wire.scan(eng.httpWireProg, headTrim)
			looksHTML = scHead.HasFlag(eng.httpWireFlags.htmlHeadOrBody)
		}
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
	stackHits, secHits, dirHits, echoHits := scanHTTPResponseSignals(sample, &f.response)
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
