package secvec

import (
	"bytes"
	"math"
	"strconv"
	"strings"
)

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

// DissectHTTP parses rawReq and/or rawResp in pure Go (zero external deps),
// embeds extracted parameters serially into both PVec(64) and PVec2x(128),
// and produces the unified whole-flow PVec2x(128) where Vec2x.ToPVec() == AggPayloadVec.
func DissectHTTP(rawReq, rawResp []byte, meta FlowMeta) FlowDissection {
	var fd FlowDissection
	var httpBlock [40]float32 // Maps directly onto PVec2x[88..127]
	var sketchTokens []string
	var structRoles []int

	if len(rawReq) > 0 || len(rawResp) > 0 {
		httpBlock[Dim2xHasHTTPCtx-88] = 1.0
	}

	// ==================== 1. Parse HTTP Request ====================
	if len(rawReq) > 0 {
		head, body := splitHTTPHeadBody(rawReq)
		lines := bytes.Split(head, []byte("\n"))
		queryParams := 0
		if len(lines) > 0 {
			reqLine := bytes.TrimRight(lines[0], "\r")
			m, target := parseRequestLine(reqLine)
			fd.Method = m
			httpBlock[Dim2xHTTPMethodRisk-88] = encodeMethodRisk(m)
			sketchTokens = append(sketchTokens, "M:"+m)
			structRoles = append(structRoles, 0)

			rawPath, rawQuery := splitPathQuery(target)
			fd.RawPath = string(rawPath)
			tpl, depth, dynCount, pathParams := normalizePath(rawPath)
			fd.EndpointTemplate = m + " " + tpl
			sketchTokens = append(sketchTokens, "P:"+tpl)

			if depth > 0 {
				httpBlock[Dim2xHTTPPathDepth-88] = clamp01(float64(depth) / 8.0)
				httpBlock[Dim2xHTTPPathDynRatio-88] = clamp01(float64(dynCount) / float64(depth))
			}
			scorePathSignals2x(rawPath, m, &httpBlock)

			for _, pp := range pathParams {
				p2 := EmbedPayload2xString(pp[1])
				fd.Params = append(fd.Params, ParamSlot{
					Location: LocPath,
					Name:     pp[0],
					Value:    pp[1],
					Vec:      p2.ToPVec(),
					Vec2x:    p2,
				})
				structRoles = append(structRoles, 1)
			}

			if len(rawQuery) > 0 {
				queryParams = extractKVQuery2x(rawQuery, LocQuery, &fd.Params, 48)
				for i := 0; i < queryParams && i < 8; i++ {
					structRoles = append(structRoles, 2)
				}
			}
		}

		// Request Headers
		hdrCount := 0
		hdrParamCount := 0
		var hdrOverflow strings.Builder
		hasAcceptLang, hasSecFetch := false, false
		hasCL, hasTE := false, false
		clCount := 0
		wafBypassHdr := 0.0
		uaVal := ""
		isUpload := 0.0
		addHeaderParam := func(name, val string) {
			if hdrParamCount < 48 {
				p2 := EmbedPayload2xString(val)
				fd.Params = append(fd.Params, ParamSlot{
					Location: LocHeader, Name: name, Value: val, Vec: p2.ToPVec(), Vec2x: p2,
				})
				hdrParamCount++
			} else if hdrOverflow.Len() < 4096 || (len(val) <= 1024 && strings.ContainsAny(val, "<>'\"`${}();|/\\=%@") && hdrOverflow.Len() < 8192) {
				if hdrOverflow.Len() > 0 {
					hdrOverflow.WriteByte('\n')
				}
				hdrOverflow.WriteString(name)
				hdrOverflow.WriteString(": ")
				hdrOverflow.WriteString(val)
			}
		}
		for i := 1; i < len(lines); i++ {
			ln := bytes.TrimRight(lines[i], "\r")
			if len(ln) == 0 {
				continue
			}
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			hdrCount++
			kLower := strings.ToLower(strings.TrimSpace(string(ln[:colon])))
			val := strings.TrimSpace(string(ln[colon+1:]))
			sketchTokens = append(sketchTokens, "H:"+kLower)
			structRoles = append(structRoles, 3)

			switch kLower {
			case "host":
				fd.Host = val
				if strings.ContainsAny(val, "'\"${}<>;/\\@") {
					addHeaderParam("host", val)
				}
			case "content-type":
				fd.ContentType = strings.ToLower(val)
				if strings.Contains(fd.ContentType, "multipart/form-data") || strings.Contains(fd.ContentType, "octet-stream") {
					isUpload = 0.95
				}
				if strings.ContainsAny(val, "<>'\"`${}()\\|%@") {
					addHeaderParam(kLower, val)
				}
			case "x-signature", "x-hub-signature", "x-hub-signature-256", "x-stripe-signature", "x-webhook-token", "x-slack-signature":
				if httpBlock[Dim2xHTTPIsWebhookRPC-88] < 0.90 {
					httpBlock[Dim2xHTTPIsWebhookRPC-88] = 0.90
				}
			case "user-agent":
				uaVal = val
				addHeaderParam("user-agent", val)
			case "accept-language":
				hasAcceptLang = true
				if strings.ContainsAny(val, "<>'\"`${}()\\|%@") {
					addHeaderParam(kLower, val)
				}
			case "sec-fetch-mode", "sec-ch-ua":
				hasSecFetch = true
				if strings.ContainsAny(val, "<>'`${}()\\|%@") {
					addHeaderParam(kLower, val)
				}
			case "authorization", "x-api-key", "x-auth-token":
				httpBlock[Dim2xHTTPHasAuth-88] = 1.0
				authVal := strings.TrimSpace(val)
				if len(authVal) > 7 && strings.EqualFold(authVal[:7], "bearer ") {
					authVal = strings.TrimSpace(authVal[7:])
				} else if len(authVal) > 6 && strings.EqualFold(authVal[:6], "basic ") {
					authVal = strings.TrimSpace(authVal[6:])
				}
				if authVal != "" {
					addHeaderParam(kLower, authVal)
				}
			case "cookie":
				if httpBlock[Dim2xHTTPHasAuth-88] < 0.8 {
					httpBlock[Dim2xHTTPHasAuth-88] = 0.8
				}
				extractCookies2x(val, &fd.Params, 24)
			case "content-length":
				hasCL = true
				clCount++
				for ci := 0; ci < len(val); ci++ {
					if val[ci] < '0' || val[ci] > '9' {
						if wafBypassHdr < 0.90 {
							wafBypassHdr = 0.90
						}
						addHeaderParam(kLower, val)
						break
					}
				}
			case "transfer-encoding":
				hasTE = true
				if strings.ContainsAny(val, "<>'\"`${}()\\|%@") {
					addHeaderParam(kLower, val)
				}
			case "referer":
				addHeaderParam(kLower, val)
			case "origin":
				if !isCleanBrowserOrigin(val) {
					addHeaderParam(kLower, val)
				}
			case "x-original-url", "x-rewrite-url", "x-override-url":
				wafBypassHdr = 0.95
				addHeaderParam(kLower, val)
			case "x-forwarded-for", "x-real-ip", "x-client-ip", "x-custom-ip-authorization", "true-client-ip":
				vl := strings.ToLower(val)
				if strings.Contains(vl, "127.0.0.1") || strings.Contains(vl, "localhost") || strings.Contains(vl, "::1") || strings.Contains(vl, "0.0.0.0") {
					if wafBypassHdr < 0.88 {
						wafBypassHdr = 0.88
					}
				}
				addHeaderParam(kLower, val)
			default:
				if val != "" && isNonTrivialHeader(kLower, val) {
					addHeaderParam(kLower, val)
				}
			}
		}
		if hdrOverflow.Len() > 0 {
			ov := hdrOverflow.String()
			p2 := EmbedPayload2xString(ov)
			fd.Params = append(fd.Params, ParamSlot{
				Location: LocHeader, Name: "_overflow", Value: ov[:minInt(len(ov), 512)], Vec: p2.ToPVec(), Vec2x: p2,
			})
		}
		scoreUserAgent2x(uaVal, hasAcceptLang, hasSecFetch, hdrCount, &httpBlock)
		if (hasCL && hasTE) || clCount > 1 {
			wafBypassHdr = 1.0 // CL+TE or duplicate CL+CL HTTP Request Smuggling signature
		}
		httpBlock[Dim2xHTTPWAFBypassHdr-88] = float32(wafBypassHdr)

		// Request Body
		if len(body) > 0 {
			bodyTrim := bytes.TrimSpace(body)
			extractBodyParams2x(bodyTrim, fd.ContentType, &fd.Params, &sketchTokens, 24)
			structRoles = append(structRoles, 4)
			scoreBodySemanticSignals2x(bodyTrim, &httpBlock)
		}
		if float32(isUpload) > httpBlock[Dim2xHTTPIsUpload-88] {
			httpBlock[Dim2xHTTPIsUpload-88] = float32(isUpload)
		}
		scoreParamKeySignals2x(fd.Params, &httpBlock)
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
		lines := bytes.Split(head, []byte("\n"))
		authChal := 0.0
		exportHdr := 0.0
		if len(lines) > 0 {
			status := parseStatusCode(bytes.TrimRight(lines[0], "\r"))
			fd.StatusCode = status
			sketchTokens = append(sketchTokens, "S:"+strconv.Itoa(status/100)+"xx")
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
		}

		for i := 1; i < len(lines); i++ {
			ln := bytes.TrimRight(lines[i], "\r")
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			kLower := strings.ToLower(strings.TrimSpace(string(ln[:colon])))
			valLower := strings.ToLower(strings.TrimSpace(string(ln[colon+1:])))
			sketchTokens = append(sketchTokens, "RH:"+kLower)
			structRoles = append(structRoles, 5)
			switch kLower {
			case "content-type":
				fd.RespContentType = valLower
			case "www-authenticate":
				authChal = 0.85
			case "location":
				if strings.Contains(valLower, "login") || strings.Contains(valLower, "auth") || strings.Contains(valLower, "sso") {
					authChal = 0.75
				}
			case "content-disposition":
				if strings.Contains(valLower, "attachment") || strings.Contains(valLower, "filename=") {
					exportHdr = 0.92
				}
			}
		}
		if float32(authChal) > httpBlock[Dim2xHTTPStatus401403-88] {
			httpBlock[Dim2xHTTPStatus401403-88] = float32(authChal)
		}

		respLog := math.Log1p(float64(len(body))) / math.Log1p(131072.0)
		amp := 0.0
		if len(rawReq) > 0 && len(body) > 256 {
			diff := math.Log1p(float64(len(body))) - math.Log1p(float64(len(rawReq)))
			if diff > 0 {
				amp = diff / 5.5
			}
		}
		lat := 0.0
		if meta.LatencyMs > 120 {
			lat = math.Log1p(meta.LatencyMs) / math.Log1p(10000.0)
		}
		httpBlock[Dim2xHTTPRespAmpDump-88] = clamp01(math.Max(math.Max(respLog*0.75, amp*0.85), math.Max(lat*0.55, exportHdr)))

		analyzeResponseBody2x(body, fd.RespContentType, &httpBlock, &sketchTokens)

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
		lp := strings.ToLower(fd.RawPath)
		isDynScript := strings.HasSuffix(lp, ".php") || strings.HasSuffix(lp, ".jsp") || strings.HasSuffix(lp, ".jspx") ||
			strings.HasSuffix(lp, ".asp") || strings.HasSuffix(lp, ".aspx") || strings.HasSuffix(lp, ".ashx")
		if fd.Method == "POST" && isDynScript && httpBlock[Dim2xHTTPBrowserUA-88] < 0.6 &&
			httpBlock[Dim2xHTTPStatus2xx3xx-88] >= 0.9 && httpBlock[Dim2xHTTPRespIsHTML-88] == 0 {
			if pooled88[DimB64JWTLike] >= 0.70 || pooled88[DimShannonEntropy] >= 0.68 || pooled88[DimPrimWebShellCode] >= 0.5 {
				httpBlock[Dim2xHTTPWebShellInteract-88] = 0.92
			}
		}
	}

	_ = structRoles // retained for deterministic single-pass parse structure

	// ==================== 3. Opaque Route/Header/Schema Sketch [120..127] ====================
	fillTokenSketchN(sketchTokens, httpBlock[Dim2xHTTPSketchStart-88:Dim2xHTTPSketchStart-88+Dim2xHTTPSketchCount])

	// Assemble whole-flow Vec2x AND stamp HTTP context + param_loc_code onto every ParamSlot.Vec2x!
	copy(fd.Vec2x[:88], pooled88[:])
	copy(fd.Vec2x[88:128], httpBlock[:])
	fd.Vec2x[Dim2xParamLocCode] = 0.0 // 0.0 = whole-transaction aggregate

	for i := range fd.Params {
		copy(fd.Params[i].Vec2x[88:128], httpBlock[:])
		fd.Params[i].Vec2x[Dim2xParamLocCode] = encodeParamLocation(fd.Params[i].Location)
		// Prevent sibling parameter contamination: scale per-slot MaxParamAtk & Coupling by this slot's own payload risk!
		var ownAtk float32
		for d := 24; d < 40; d++ {
			if fd.Params[i].Vec[d] > ownAtk {
				ownAtk = fd.Params[i].Vec[d]
			}
		}
		for d := 64; d < 76; d++ {
			if fd.Params[i].Vec2x[d] > ownAtk {
				ownAtk = fd.Params[i].Vec2x[d]
			}
		}
		if ownAtk < 0.15 && fd.Params[i].Vec[DimQuoteImbalance] < 0.40 && fd.Params[i].Vec[DimWeirdWhitespace] < 0.50 {
			fd.Params[i].Vec2x[Dim2xHTTPMaxParamAtk] = ownAtk
			fd.Params[i].Vec2x[Dim2xHTTPCoupling] = 0
			fd.Params[i].Vec2x[Dim2xHTTPEchoCmd] = 0
			fd.Params[i].Vec2x[Dim2xHTTPLeakStackSQL] = 0
			fd.Params[i].Vec2x[Dim2xHTTPLeakSecret] = 0
		}
	}

	return fd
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

func parseRequestLine(line []byte) (method, target string) {
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 <= 0 {
		return "GET", string(line)
	}
	method = strings.ToUpper(string(line[:sp1]))
	rest := bytes.TrimLeft(line[sp1+1:], " ")
	sp2 := bytes.IndexByte(rest, ' ')
	if sp2 < 0 {
		return method, string(rest)
	}
	return method, string(rest[:sp2])
}

func isCleanBrowserOrigin(val string) bool {
	s := strings.TrimSpace(val)
	if s == "" || strings.EqualFold(s, "null") {
		return true
	}
	if len(s) > 160 || strings.ContainsAny(s, " \t\r\n'\"<>`${};|\\@%?#") {
		return false
	}
	low := strings.ToLower(s)
	var hostPort string
	switch {
	case strings.HasPrefix(low, "https://"):
		hostPort = low[8:]
	case strings.HasPrefix(low, "http://"):
		hostPort = low[7:]
	default:
		return false
	}
	if hostPort == "" || strings.Contains(hostPort, "/") {
		return false
	}
	// Never skip cloud metadata, OOB callback domains, or obfuscated hex/octal/decimal hosts in Origin
	if strings.Contains(hostPort, "169.254.") || strings.Contains(hostPort, "100.100.100.200") ||
		strings.Contains(hostPort, "metadata.google") || strings.Contains(hostPort, "oast.") ||
		strings.Contains(hostPort, "interact.sh") || strings.Contains(hostPort, "burpcollaborator") ||
		strings.Contains(hostPort, "dnslog.") || strings.HasPrefix(hostPort, "0x") || strings.HasPrefix(hostPort, "0177") {
		return false
	}
	return true
}

func splitPathQuery(target string) (pathPart, queryPart []byte) {
	// Only strip scheme://authority for RFC 7230 absolute-form proxy requests (e.g. "GET http://host/path?q=1"),
	// NEVER when target is origin-form ("/api/fetch?url=http://169.254.169.254/...") where "://" appears inside query!
	if len(target) > 0 && target[0] != '/' {
		if idx := strings.Index(target, "://"); idx > 0 {
			qPos := strings.IndexByte(target, '?')
			slPos := strings.IndexByte(target, '/')
			if (qPos < 0 || idx < qPos) && (slPos < 0 || idx < slPos) {
				validScheme := (target[0] >= 'a' && target[0] <= 'z') || (target[0] >= 'A' && target[0] <= 'Z')
				for i := 1; validScheme && i < idx; i++ {
					c := target[i]
					validScheme = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
						(c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
				}
				if validScheme {
					rest := target[idx+3:]
					if sl := strings.IndexByte(rest, '/'); sl >= 0 {
						target = rest[sl:]
					} else if q := strings.IndexByte(rest, '?'); q >= 0 {
						target = "/" + rest[q:]
					} else {
						target = "/"
					}
				}
			}
		}
	}
	if q := strings.IndexByte(target, '?'); q >= 0 {
		return []byte(target[:q]), []byte(target[q+1:])
	}
	return []byte(target), nil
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

func normalizePath(rawPath []byte) (tpl string, depth, dynCount int, dynParams [][2]string) {
	p := string(rawPath)
	if p == "" || p == "/" {
		return "/", 0, 0, nil
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	normParts := make([]string, 0, len(parts))
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		depth++
		switch {
		case isAllDigits(seg):
			normParts = append(normParts, "{int}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		case isUUIDSeg(seg):
			normParts = append(normParts, "{uuid}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		case len(seg) >= 16 && isAllHex(seg):
			normParts = append(normParts, "{hex}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		case strings.ContainsAny(seg, "'\"<>()${};|%") || seg == "..":
			normParts = append(normParts, "{suspect}")
			dynCount++
			dynParams = append(dynParams, [2]string{"path." + strconv.Itoa(i), seg})
		default:
			normParts = append(normParts, strings.ToLower(seg))
		}
	}
	return "/" + strings.Join(normParts, "/"), depth, dynCount, dynParams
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

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if unhex(s[i]) < 0 {
			return false
		}
	}
	return len(s) > 0
}

func isUUIDSeg(s string) bool {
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

func scorePathSignals2x(rawPath []byte, method string, hb *[40]float32) {
	lp := strings.ToLower(string(rawPath))
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp"} {
		if strings.HasSuffix(lp, ext) {
			hb[Dim2xHTTPIsStaticExt-88] = 1.0
			break
		}
	}
	for _, tok := range []string{"/login", "/signin", "/sign-in", "/oauth", "/sso", "/auth/", "/authenticate", "/token", "/mfa", "/2fa", "/session"} {
		if strings.Contains(lp, tok) {
			hb[Dim2xHTTPIsAuthLogin-88] = 0.95
			break
		}
	}
	for _, tok := range []string{"/export", "/backup", "/dump", "/download/all", "/batch-download", ".sql", ".csv", ".tar.gz", ".bak"} {
		if strings.Contains(lp, tok) {
			hb[Dim2xHTTPIsBulkExport-88] = 0.95
			break
		}
	}
	if method == "POST" || method == "PUT" {
		for _, tok := range []string{"/upload", "/avatar", "/import", "/attachment", "/media"} {
			if strings.Contains(lp, tok) {
				hb[Dim2xHTTPIsUpload-88] = 0.85
				break
			}
		}
	}
	for _, tok := range []string{"/webhook", "/callback", "/notify", "/rpc", "/jsonrpc", "/graphql", "/mcp", "/grpc"} {
		if strings.Contains(lp, tok) {
			hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
			break
		}
	}
	for _, tok := range []string{"/admin", "/manage", "/console", "/internal", "/system", "/settings", "/config", "/role", "/permission", ".php", ".jsp", ".asp", ".aspx", "/cgi-bin"} {
		if strings.Contains(lp, tok) {
			// If already flagged specifically as login or bulk export, keep admin secondary so classes remain orthogonal
			if hb[Dim2xHTTPIsAuthLogin-88] >= 0.9 || hb[Dim2xHTTPIsBulkExport-88] >= 0.9 {
				hb[Dim2xHTTPIsAdmin-88] = 0.35
			} else {
				hb[Dim2xHTTPIsAdmin-88] = 0.92
			}
			break
		}
	}
	for _, tok := range []string{"/.env", "/.git", "/actuator", "/swagger", "/openapi", "/api-docs", "/debug", "/phpinfo", "/server-status", "/pprof", "/heapdump", "/trace"} {
		if strings.Contains(lp, tok) {
			hb[Dim2xHTTPDebugProbe-88] = 0.95
			if hb[Dim2xHTTPIsAdmin-88] > 0.30 {
				hb[Dim2xHTTPIsAdmin-88] = 0.25
			}
			break
		}
	}
	if hb[Dim2xHTTPDebugProbe-88] == 0 && (strings.Contains(lp, "/metrics") || strings.Contains(lp, "/.well-known")) {
		hb[Dim2xHTTPDebugProbe-88] = 0.22
	}
}

func scoreBodySemanticSignals2x(bodyTrim []byte, hb *[40]float32) {
	sample := bodyTrim
	if len(sample) > 2048 {
		sample = sample[:2048]
	}
	lower := bytes.ToLower(sample)
	if bytes.Contains(lower, []byte("content-disposition: form-data")) && bytes.Contains(lower, []byte("filename=")) {
		hb[Dim2xHTTPIsUpload-88] = 1.0
	}
	if bytes.Contains(lower, []byte("\"jsonrpc\"")) || bytes.Contains(lower, []byte("\"query\":\"query")) || bytes.Contains(lower, []byte("\"query\":\"mutation")) || bytes.Contains(lower, []byte("\"query\": \"query")) {
		if hb[Dim2xHTTPIsWebhookRPC-88] < 0.95 {
			hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
		}
	}
}

func isNonTrivialHeader(kLower, val string) bool {
	if strings.ContainsAny(val, "<>'\"`${}();|\\=%@") {
		return true
	}
	if strings.HasPrefix(kLower, "x-") {
		return true
	}
	switch kLower {
	case "accept", "accept-encoding", "connection", "cache-control", "pragma",
		"upgrade-insecure-requests", "dnt", "te", "priority",
		"sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
		"sec-ch-ua-mobile", "sec-ch-ua-platform":
		return false
	}
	return true
}

func scoreParamKeySignals2x(params []ParamSlot, hb *[40]float32) {
	for _, p := range params {
		if p.Location == LocHeader || p.Location == LocCookie {
			continue
		}
		kl := strings.ToLower(p.Name)
		switch kl {
		case "password", "passwd", "pass", "pwd", "grant_type", "client_secret", "otp", "totp":
			if hb[Dim2xHTTPIsAuthLogin-88] < 0.92 {
				hb[Dim2xHTTPIsAuthLogin-88] = 0.92
			}
		case "jsonrpc":
			hb[Dim2xHTTPIsWebhookRPC-88] = 1.0
		case "limit", "page_size", "rows":
			if n, err := strconv.Atoi(p.Value); err == nil && n >= 1000 {
				if hb[Dim2xHTTPIsBulkExport-88] < 0.88 {
					hb[Dim2xHTTPIsBulkExport-88] = 0.88
				}
			}
		}
	}
}

func isSuspiciousQueryKey(k string) bool {
	if isSuspiciousParamKey(k) {
		return true
	}
	if strings.ContainsAny(k, " \t/%=") {
		return true
	}
	lk := strings.ToLower(k)
	return strings.Contains(lk, "union") || strings.Contains(lk, "select") || strings.Contains(lk, "..")
}

func hasSuspiciousOverflowBytes(b []byte) bool {
	for _, c := range b {
		switch c {
		case '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '/', '\\', '%':
			return true
		}
	}
	return bytes.Contains(b, []byte("__proto__")) || bytes.Contains(b, []byte("constructor"))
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

func extractKVQuery2x(raw []byte, loc ParamLocation, out *[]ParamSlot, limit int) int {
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
			var k, v string
			if eq >= 0 {
				k = string(p[:eq])
				v = string(p[eq+1:])
			} else {
				k = "_raw"
				v = string(p)
			}
			vClean := strings.ReplaceAll(v, "+", " ")
			kClean := strings.ReplaceAll(k, "+", " ")
			if eq >= 0 && isSuspiciousQueryKey(kClean) {
				kvExpr := kClean + "=" + vClean
				p2 := EmbedPayload2xString(kvExpr)
				*out = append(*out, ParamSlot{
					Location: loc,
					Name:     k,
					Value:    v,
					Vec:      p2.ToPVec(),
					Vec2x:    p2,
				})
			} else {
				p2 := EmbedPayload2xString(vClean)
				*out = append(*out, ParamSlot{
					Location: loc,
					Name:     k,
					Value:    v,
					Vec:      p2.ToPVec(),
					Vec2x:    p2,
				})
			}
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
		p2 := EmbedPayload2xString(ov)
		*out = append(*out, ParamSlot{
			Location: loc,
			Name:     "_overflow",
			Value:    ov[:minInt(len(ov), 512)],
			Vec:      p2.ToPVec(),
			Vec2x:    p2,
		})
	}
	return cnt
}

func extractCookies2x(cookieHdr string, out *[]ParamSlot, limit int) {
	added := 0
	n := len(cookieHdr)
	start := 0
	var overflow strings.Builder
	for i := 0; i <= n; i++ {
		if i < n && cookieHdr[i] != ';' {
			continue
		}
		p := strings.TrimSpace(cookieHdr[start:i])
		start = i + 1
		eq := strings.IndexByte(p, '=')
		if eq <= 0 {
			continue
		}
		k := p[:eq]
		v := p[eq+1:]
		if added < limit {
			val := v
			if isSuspiciousQueryKey(k) {
				val = k + "=" + v
			}
			p2 := EmbedPayload2xString(val)
			*out = append(*out, ParamSlot{
				Location: LocCookie,
				Name:     k,
				Value:    v,
				Vec:      p2.ToPVec(),
				Vec2x:    p2,
			})
			added++
		} else {
			if overflow.Len() < 4096 || (len(v) <= 1024 && strings.ContainsAny(k+v, "<>'\"`${}();|/\\=%") && overflow.Len() < 8192) {
				if overflow.Len() > 0 {
					overflow.WriteString("; ")
				}
				overflow.WriteString(k)
				overflow.WriteByte('=')
				overflow.WriteString(v)
			}
		}
	}
	if overflow.Len() > 0 {
		ov := overflow.String()
		p2 := EmbedPayload2xString(ov)
		*out = append(*out, ParamSlot{
			Location: LocCookie,
			Name:     "_overflow",
			Value:    ov[:minInt(len(ov), 512)],
			Vec:      p2.ToPVec(),
			Vec2x:    p2,
		})
	}
}

func scoreUserAgent2x(ua string, hasAcceptLang, hasSecFetch bool, hdrCount int, hb *[40]float32) {
	lu := strings.ToLower(ua)
	if lu == "" {
		hb[Dim2xHTTPScannerUA-88] = 0.70
		return
	}
	for _, tool := range []string{"sqlmap", "nuclei", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "ffuf", "wfuzz", "feroxbuster", "xray", "awvs", "burp", "acunetix", "nessus"} {
		if strings.Contains(lu, tool) {
			hb[Dim2xHTTPScannerUA-88] = 1.00
			return
		}
	}
	for _, agent := range []string{"claude", "gpt", "agent", "mcp", "langchain", "python-httpx", "python-requests", "aiohttp", "go-http-client", "curl/", "wget/"} {
		if strings.Contains(lu, agent) {
			hb[Dim2xHTTPScannerUA-88] = 0.76
			return
		}
	}
	for _, sdk := range []string{"okhttp", "axios/", "prometheus/", "kube-probe/"} {
		if strings.Contains(lu, sdk) {
			hb[Dim2xHTTPScannerUA-88] = 0.18
			return
		}
	}
	if strings.Contains(lu, "mozilla/5.0") && (strings.Contains(lu, "applewebkit") || strings.Contains(lu, "gecko") ||
		strings.Contains(lu, "chrome/") || strings.Contains(lu, "firefox/") || strings.Contains(lu, "safari/") || strings.Contains(lu, "edg/")) {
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

func extractBodyParams2x(body []byte, contentType string, out *[]ParamSlot, sketchTokens *[]string, limit int) (count, maxDepth int) {
	if len(body) == 0 {
		return 0, 0
	}
	if (body[0] == '{' || body[0] == '[') || strings.Contains(contentType, "json") {
		return scanJSONLeaves2x(body, out, sketchTokens, limit)
	}
	if strings.Contains(contentType, "x-www-form-urlencoded") || (bytes.Contains(body, []byte("=")) && !bytes.ContainsAny(body, "<>\n")) {
		cnt := extractKVQuery2x(body, LocBody, out, limit)
		return cnt, 1
	}
	p2 := EmbedPayload2x(body)
	*out = append(*out, ParamSlot{
		Location: LocBody,
		Name:     "_body",
		Value:    string(body[:minInt(len(body), 512)]),
		Vec:      p2.ToPVec(),
		Vec2x:    p2,
	})
	depth := bytes.Count(body[:minInt(len(body), 1024)], []byte("<")) / 2
	if depth > 6 {
		depth = 6
	}
	return 1, depth
}

func isSuspiciousParamKey(k string) bool {
	if len(k) == 0 {
		return false
	}
	if k[0] == '$' || k == "__proto__" || k == "__type" || k == "constructor" || k == "prototype" || k == "@type" {
		return true
	}
	return strings.ContainsAny(k, "<>'\"`${}();|\\")
}

func scanJSONLeaves2x(b []byte, out *[]ParamSlot, sketchTokens *[]string, limit int) (count, maxDepth int) {
	depth := 0
	n := len(b)
	var lastKey string
	expectVal := false
	added := 0
	var overflow strings.Builder

	appendOverflow := func(s string) {
		if len(s) == 0 {
			return
		}
		if overflow.Len()+len(s) <= 4096 {
			if overflow.Len() > 0 {
				overflow.WriteByte(' ')
			}
			overflow.WriteString(s)
		} else if len(s) <= 1024 && (isSuspiciousParamKey(s) || strings.ContainsAny(s, "<>'\"`${}();|/\\=%")) {
			// Retain suspicious overflow elements if buffer already full
			if overflow.Len() < 8192 {
				overflow.WriteByte(' ')
				overflow.WriteString(s)
			}
		}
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
			strVal, next := readJSONString(b, i)
			i = next
			j := i
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j < n && b[j] == ':' {
				lastKey = strVal
				*sketchTokens = append(*sketchTokens, "JK:"+strings.ToLower(strVal))
				if isSuspiciousParamKey(strVal) {
					keyExpr := `"` + strVal + `":`
					if strVal == "__proto__" || strVal == "constructor" || strVal == "prototype" {
						keyExpr = `{"` + strVal + `":{"polluted":1}}`
					}
					if added < limit {
						p2 := EmbedPayload2xString(keyExpr)
						*out = append(*out, ParamSlot{
							Location: LocBody, Name: strVal, Value: keyExpr, Vec: p2.ToPVec(), Vec2x: p2,
						})
						added++
					} else {
						appendOverflow(keyExpr)
					}
				}
			} else {
				count++
				if added < limit {
					k := lastKey
					if k == "" {
						k = "json_item"
					}
					p2 := EmbedPayload2xString(strVal)
					*out = append(*out, ParamSlot{
						Location: LocBody, Name: k, Value: strVal, Vec: p2.ToPVec(), Vec2x: p2,
					})
					added++
				} else {
					appendOverflow(strVal)
				}
				expectVal = false
			}
		default:
			if expectVal && ((c >= '0' && c <= '9') || c == '-' || c == 't' || c == 'f' || c == 'n') {
				start := i
				for i < n && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] > ' ' {
					i++
				}
				lit := string(b[start:i])
				count++
				if added < limit && lit != "null" {
					k := lastKey
					if k == "" {
						k = "json_scalar"
					}
					p2 := EmbedPayload2xString(lit)
					*out = append(*out, ParamSlot{
						Location: LocBody, Name: k, Value: lit, Vec: p2.ToPVec(), Vec2x: p2,
					})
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
		p2 := EmbedPayload2xString(ov)
		*out = append(*out, ParamSlot{
			Location: LocBody, Name: "_overflow", Value: ov[:minInt(len(ov), 512)], Vec: p2.ToPVec(), Vec2x: p2,
		})
	}
	return count, maxDepth
}

func readJSONString(b []byte, startQuote int) (string, int) {
	var sb strings.Builder
	i := startQuote + 1
	for i < len(b) {
		c := b[i]
		if c == '\\' && i+1 < len(b) {
			sb.WriteByte(b[i])
			sb.WriteByte(b[i+1])
			i += 2
			continue
		}
		if c == '"' {
			return sb.String(), i + 1
		}
		sb.WriteByte(c)
		i++
	}
	return sb.String(), len(b)
}

func poolParamVectors2x(params []ParamSlot, hb *[40]float32) [88]float32 {
	var maxAtk float32
	anomalous := 0
	bestIdx := 0
	bestRisk := float32(-1)

	for idx, p := range params {
		pv := p.Vec
		var pAtk float32
		for d := 24; d < 40; d++ {
			if pv[d] > pAtk {
				pAtk = pv[d]
			}
		}
		for d := 64; d < 76; d++ {
			if p.Vec2x[d] > pAtk {
				pAtk = p.Vec2x[d]
			}
		}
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
	for _, p := range params {
		var pSupp float32
		if p.Vec[DimPrimPromptInj] < 0.45 {
			for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
				if p.Vec2x[d] > pSupp {
					pSupp = p.Vec2x[d]
				}
			}
		}
		if pSupp >= 0.65 {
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
	rest := bytes.TrimLeft(statusLine[sp+1:], " ")
	if len(rest) < 3 {
		return 0
	}
	code, err := strconv.Atoi(string(rest[:3]))
	if err != nil {
		return 0
	}
	return code
}

func analyzeResponseBody2x(body []byte, respCT string, hb *[40]float32, sketchTokens *[]string) {
	if len(body) == 0 {
		return
	}
	sample := body
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	trim := bytes.TrimSpace(sample)
	if len(trim) == 0 {
		return
	}

	looksJSON := trim[0] == '{' || trim[0] == '['
	looksHTML := hasPrefixFold(trim, "<!doctype html") || hasPrefixFold(trim, "<html") ||
		bytes.Contains(trim[:minInt(len(trim), 256)], []byte("<head")) ||
		bytes.Contains(trim[:minInt(len(trim), 256)], []byte("<body"))

	lower := bytes.ToLower(sample)

	if looksHTML || strings.Contains(respCT, "text/html") {
		hb[Dim2xHTTPRespIsHTML-88] = 1.0
		*sketchTokens = append(*sketchTokens, "RT:html")
	} else if looksJSON || strings.Contains(respCT, "json") {
		hb[Dim2xHTTPRespIsJSON-88] = 1.0
		*sketchTokens = append(*sketchTokens, "RT:json")
		extractResponseSchemaKeys(sample, sketchTokens, 16)
	}

	// Bulk record dump / CSV / SQL dump signature
	dumpScore := float64(hb[Dim2xHTTPRespAmpDump-88])
	if strings.Contains(respCT, "text/csv") || strings.Contains(respCT, "application/sql") ||
		bytes.Contains(lower, []byte("insert into ")) {
		dumpScore = math.Max(dumpScore, 0.92)
	}
	lines := bytes.Split(sample, []byte("\n"))
	if len(lines) >= 4 {
		commaLines := 0
		for _, ln := range lines[:minInt(len(lines), 16)] {
			if bytes.Count(ln, []byte(",")) >= 2 && !bytes.ContainsAny(ln, "{}") {
				commaLines++
			}
		}
		if commaLines >= 3 {
			dumpScore = math.Max(dumpScore, 0.88)
		}
	}
	hb[Dim2xHTTPRespAmpDump-88] = clamp01(dumpScore)

	// Single-pass compiled minirehs C99 MVS scan for Stack/SQL, Secret, DirList, & Command Echo leaks
	stackHits, secHits, dirHits, echoHits := scanHTTPResponseSignals(lower)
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
	if len(lines) >= 4 {
		colonLines := 0
		for _, ln := range lines {
			if bytes.Count(ln, []byte(":")) >= 5 {
				colonLines++
			}
		}
		if colonLines >= 3 {
			colonLineBonus = 0.45
		}
	}
	hb[Dim2xHTTPEchoCmd-88] = clamp01(float64(echoHits)*0.55 + colonLineBonus)
}

func extractResponseSchemaKeys(sample []byte, sketchTokens *[]string, limit int) {
	added := 0
	for i := 0; i < len(sample) && added < limit; i++ {
		if sample[i] == '"' {
			key, next := readJSONString(sample, i)
			i = next
			j := i
			for j < len(sample) && sample[j] <= ' ' {
				j++
			}
			if j < len(sample) && sample[j] == ':' && len(key) <= 32 {
				*sketchTokens = append(*sketchTokens, "RK:"+strings.ToLower(key))
				added++
			}
		}
	}
}

func fillTokenSketchN(tokens []string, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	nb := uint64(len(dst))
	if nb == 0 {
		return
	}
	for _, tok := range tokens {
		var h uint64 = 0xcbf29ce484222325
		for i := 0; i < len(tok); i++ {
			h = (h ^ uint64(tok[i])) * 0x100000001b3
		}
		h ^= h >> 30
		h *= 0xbf58476d1ce4e5b9
		h ^= h >> 31
		bucket := int(h % nb)
		sign := float32(1.0)
		if (h>>7)&1 == 1 {
			sign = -1.0
		}
		dst[bucket] += sign
	}
	var normSq float64
	for _, x := range dst {
		normSq += float64(x * x)
	}
	if normSq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(normSq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
