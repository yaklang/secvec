//go:build minirehs_regions

package secvec

import (
	"errors"
	"strconv"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HTTPBizKeyAlias maps a service-specific parameter or JSON key spelling to a
// canonical business key (for example mapping "rev_amt_fen" -> "refund_amount").
type HTTPBizKeyAlias struct {
	Name string
	As   string
}

// WithBizKeyAliases returns an immutable profile copy configured with custom
// tenant business key aliases for zero-rescan business action recognition.
func (p *HTTPProfile) WithBizKeyAliases(aliases ...HTTPBizKeyAlias) (*HTTPProfile, error) {
	if len(aliases) > 512 {
		return nil, errors.New("secvec: too many business key aliases")
	}
	var cp HTTPProfile
	if p != nil {
		cp = *p
	}
	if len(aliases) == 0 {
		cp.bizKeyAliases = nil
		return &cp, nil
	}
	m := make(map[string]string, len(aliases))
	for _, a := range aliases {
		k := normAliasIdent(a.Name)
		as := normAliasIdent(a.As)
		if k == "" || as == "" {
			return nil, errors.New("secvec: empty business key alias")
		}
		lo, hi := bizKeyLiteralMask.Matches([]byte(as))
		if lo == 0 && hi == 0 {
			return nil, errors.New("secvec: unknown canonical business key target: " + a.As)
		}
		m[k] = as
	}
	cp.bizKeyAliases = m
	return &cp, nil
}

func (p *HTTPProfile) lookupBizAliasTarget(name string) string {
	if p == nil || len(p.bizKeyAliases) == 0 {
		return ""
	}
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		name = name[1 : len(name)-1]
	}
	if len(name) == 0 || len(name) > 64 {
		return ""
	}
	if as, ok := p.bizKeyAliases[name]; ok {
		return as
	}
	var buf [64]byte
	hasUpper := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
			hasUpper = true
		}
		buf[i] = c
	}
	if !hasUpper {
		return ""
	}
	if as, ok := p.bizKeyAliases[unsafe.String(&buf[0], len(name))]; ok {
		return as
	}
	return ""
}

// AccessLogDetection combines single-pass attack detection and modality-aware
// business context classification for CLF or JSON access-log records.
type AccessLogDetection struct {
	Result        DetectionResult     `json:"result"`
	Business      HTTPBusinessContext `json:"business"`
	Method        string              `json:"method,omitempty"`
	Target        string              `json:"target,omitempty"`
	StatusCode    int                 `json:"status_code,omitempty"`
	ResponseBytes int64               `json:"response_bytes,omitempty"`
}

var accessLogFieldPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	const selected = 1<<plans.FlowTarget |
		1<<plans.FlowQueryName | 1<<plans.FlowQueryValue |
		1<<plans.FlowHeaderValue |
		1<<plans.FlowJSONName | 1<<plans.FlowJSONString | 1<<plans.FlowJSONLiteral
	return compileFieldSources(false, selected, []ragel.FlowSource{plans.AccessLogSource(false)}, false)
})

// LastBizVector returns the finalized 1024-dimensional single-pass business
// feature vector accumulated during the most recent HTTP or access-log call on w.
func (w *HTTPRegionWorkspace) LastBizVector() HTTPBizVector {
	if w == nil {
		return HTTPBizVector{}
	}
	return w.lastBizAccum.vec
}

// DetectHTTPExchangeResultInto runs single-pass HTTP request detection and,
// when rawResp is non-empty, fuses single-pass HTTP response status, headers,
// and structured body schema into the returned DetectionResult.Business context.
func (d *HTTPDetector) DetectHTTPExchangeResultInto(
	rawReq, rawResp []byte,
	cfg HTTPMultiConfig,
	profile *HTTPProfile,
	w *HTTPRegionWorkspace,
	input HTTPInputState,
) (DetectionResult, error) {
	res, err := d.DetectResultInto(rawReq, cfg, profile, w, input)
	if err != nil || w == nil {
		return res, err
	}
	if len(rawResp) > 0 {
		var proto httpProtocolFacts
		proto.biz = w.lastBizAccum
		proto.method = w.lastBizMethod
		var pendingRespKey string
		emitResp := func(fr *FieldResult) {
			lf := fr.liveFacts()
			raw := clampRawSlice(rawResp, lf.RawStart, lf.RawEnd)
			text := unsafe.String(unsafe.SliceData(raw), len(raw))
			v, ok := fr.vectorPtr()
			proto.observeResponse(fr, v, ok)
			switch fr.Identity.Part {
			case plans.FlowStatusCode:
				proto.biz.observeResponseStatus(proto.response.status)
			case plans.FlowHeaderName:
				proto.biz.observeHeaderName(fr.Identity.Property.Role, text)
			case plans.FlowHeaderValue:
				proto.biz.observeResponseHeader(fr.Identity.Property.Role, raw)
				if proto.biz.pendingEncHdr != 0 || fr.Identity.Property.Role == plans.HeaderContentEncoding || fr.Identity.Property.Role == plans.HeaderContentType {
					proto.biz.observeRequestHeader(fr.Identity.Property.Role, "", raw)
				}
			case plans.FlowJSONName:
				proto.biz.observeResponseKey(raw)
				proto.biz.observeKey(LocBody, int32(fr.Identity.Scope.ID), text, -1)
				pendingRespKey = text
			case plans.FlowJSONString, plans.FlowJSONLiteral:
				proto.biz.modalities |= BizModRespBody
				if pendingRespKey != "" {
					proto.biz.observeValue(LocBody, int32(fr.Identity.Scope.ID), pendingRespKey, raw)
					pendingRespKey = ""
				}
			case plans.FlowBody, plans.FlowOpaque:
				proto.biz.modalities |= BizModRespBody
				proto.biz.observeRawBody(raw)
			}
		}
		if rerr := w.session.resetHTTPPtr(plans.FlowResponse, 0, emitResp); rerr == nil {
			_, _ = w.session.Feed(rawResp, true)
		}
		biz := proto.finalizeBusinessContext()
		w.lastBizAccum = proto.biz
		if biz.Known() || biz.AppEncrypted || biz.Modalities != 0 {
			res.Business = &biz
		}
	}
	return res, nil
}

// DetectAccessLogInto inspects a single CLF/Combined or JSON access-log record
// in one pass through the compiled access-log grammar and evaluates both
// attack detection and missing-modality-aware business function recognition.
func (d *HTTPDetector) DetectAccessLogInto(
	line []byte,
	cfg HTTPMultiConfig,
	profile *HTTPProfile,
	w *HTTPRegionWorkspace,
) (AccessLogDetection, error) {
	if d == nil || d.filter == nil || w == nil {
		return AccessLogDetection{}, errors.New("secvec: initialized HTTP detector and workspace required")
	}
	if len(line) == 0 {
		return AccessLogDetection{}, errors.New("secvec: empty access log record")
	}
	fp, err := accessLogFieldPlan()
	if err != nil {
		return AccessLogDetection{}, err
	}

	var (
		cursor       ragel.FlowCursor
		proto        httpProtocolFacts
		out          AccessLogDetection
		isJSONLog    bool
		curJSONKey   string
		reqLineVal   string
		uriVal       string
		queryVal     string
		uaVal        string
		refVal       string
		reqBodyVal   string
		respBodyVal  string
		contentType  string
		queryStart   int
		queryEnd     int
		hasCLFTarget bool
	)

	sink := accessLogSink{
		line: line,
		onField: func(o ragel.FlowOutput) {
			id := o.Identity()
			f := o.Facts()
			raw := clampRawSlice(line, f.RawStart, f.RawEnd)
			text := unsafe.String(unsafe.SliceData(raw), len(raw))
			switch id.Part {
			case plans.FlowMethod:
				out.Method = text
				proto.method = text
				proto.observeMethodWire(text)
				proto.biz.observeMethod(proto.request.method, text)
			case plans.FlowTarget:
				hasCLFTarget = true
				uriVal = text
				proto.observeTargetWire(text, raw, &f.Raw.Mask)
				proto.biz.observePath(raw)
			case plans.FlowQueryName:
				if queryStart == 0 && f.RawStart > 0 {
					queryStart = f.RawStart
				}
				queryEnd = f.RawEnd
				curJSONKey = text
				keyUse := text
				if as := profile.lookupBizAliasTarget(text); as != "" {
					keyUse = as
				}
				proto.biz.observeKey(LocQuery, int32(id.Parent), keyUse, -1)
			case plans.FlowQueryValue:
				if queryStart == 0 && f.RawStart > 0 {
					queryStart = f.RawStart
				}
				queryEnd = f.RawEnd
				proto.biz.observeValue(LocQuery, int32(id.Parent), curJSONKey, raw)
			case plans.FlowStatusCode:
				tok, _ := o.Exact(ragel.RawView)
				code := plans.StatusValue(tok)
				if code == 0 {
					if v, perr := strconv.Atoi(text); perr == nil {
						code = v
					}
				}
				out.StatusCode = code
				proto.response.status = code
				proto.biz.observeResponseStatus(code)
			case plans.FlowHeaderValue:
				switch f.Role {
				case plans.AccessReferer:
					refVal = text
					proto.biz.modalities |= BizModHeaders
				case plans.AccessUserAgent:
					uaVal = text
					proto.biz.modalities |= BizModHeaders
				}
			case plans.FlowOpaque:
				if f.Role == plans.AccessRespBytes {
					if n, perr := strconv.ParseInt(text, 10, 64); perr == nil && n >= 0 {
						out.ResponseBytes = n
					}
				}
			case plans.FlowJSONName:
				isJSONLog = true
				curJSONKey = text
			case plans.FlowJSONString, plans.FlowJSONLiteral:
				if !isJSONLog {
					return
				}
				switch {
				case eqFoldTrimJSONKey(curJSONKey, "method") || eqFoldTrimJSONKey(curJSONKey, "http_method") ||
					eqFoldTrimJSONKey(curJSONKey, "request_method") || eqFoldTrimJSONKey(curJSONKey, "clientrequestmethod"):
					out.Method = text
					proto.method = text
					proto.observeMethodWire(text)
					proto.biz.observeMethod(proto.request.method, text)
				case eqFoldTrimJSONKey(curJSONKey, "uri") || eqFoldTrimJSONKey(curJSONKey, "request_uri") ||
					eqFoldTrimJSONKey(curJSONKey, "path") || eqFoldTrimJSONKey(curJSONKey, "url") ||
					eqFoldTrimJSONKey(curJSONKey, "clientrequesturi") || eqFoldTrimJSONKey(curJSONKey, "clientrequestpath"):
					uriVal = text
				case eqFoldTrimJSONKey(curJSONKey, "query") || eqFoldTrimJSONKey(curJSONKey, "query_string") ||
					eqFoldTrimJSONKey(curJSONKey, "querystring") || eqFoldTrimJSONKey(curJSONKey, "args"):
					queryVal = text
				case eqFoldTrimJSONKey(curJSONKey, "request") || eqFoldTrimJSONKey(curJSONKey, "request_line"):
					reqLineVal = text
				case eqFoldTrimJSONKey(curJSONKey, "status") || eqFoldTrimJSONKey(curJSONKey, "status_code") ||
					eqFoldTrimJSONKey(curJSONKey, "http_status") || eqFoldTrimJSONKey(curJSONKey, "response_code") ||
					eqFoldTrimJSONKey(curJSONKey, "edgeresponsestatus"):
					if v, perr := strconv.Atoi(text); perr == nil {
						out.StatusCode = v
						proto.response.status = v
						proto.biz.observeResponseStatus(v)
					}
				case eqFoldTrimJSONKey(curJSONKey, "bytes_sent") || eqFoldTrimJSONKey(curJSONKey, "body_bytes_sent") || eqFoldTrimJSONKey(curJSONKey, "response_bytes"):
					if v, perr := strconv.ParseInt(text, 10, 64); perr == nil && v >= 0 {
						out.ResponseBytes = v
					}
				case eqFoldTrimJSONKey(curJSONKey, "user_agent") || eqFoldTrimJSONKey(curJSONKey, "http_user_agent") || eqFoldTrimJSONKey(curJSONKey, "ua"):
					uaVal = text
				case eqFoldTrimJSONKey(curJSONKey, "referer") || eqFoldTrimJSONKey(curJSONKey, "http_referer"):
					refVal = text
				case eqFoldTrimJSONKey(curJSONKey, "content_type") || eqFoldTrimJSONKey(curJSONKey, "http_content_type"):
					contentType = text
				case eqFoldTrimJSONKey(curJSONKey, "request_body") || eqFoldTrimJSONKey(curJSONKey, "body") || eqFoldTrimJSONKey(curJSONKey, "req_body"):
					reqBodyVal = unescapeJSONLogString(text)
				case eqFoldTrimJSONKey(curJSONKey, "response_body") || eqFoldTrimJSONKey(curJSONKey, "resp_body"):
					respBodyVal = unescapeJSONLogString(text)
				}
			}
		},
	}

	if err := cursor.Reset(fp, plans.FlowAccessLog, 0, &sink); err != nil {
		return AccessLogDetection{}, err
	}
	if _, err := cursor.Feed(line, true); err != nil {
		return AccessLogDetection{}, err
	}

	// Reconstruct canonical wire representation from committed single-pass spans
	// so the full HTTPDetector (including query HPP, path normalization, UA, PI, DLP)
	// runs with exact multi-field context while preserving access-log modality masks.
	if reqLineVal != "" && uriVal == "" {
		m, u := splitAccessRequestLine(reqLineVal)
		if out.Method == "" && m != "" {
			out.Method = m
			proto.method = m
			proto.observeMethodWire(m)
		}
		uriVal = u
	}
	if out.Method == "" {
		out.Method = "GET"
	}
	target := uriVal
	if target == "" {
		target = "/"
	}
	if hasCLFTarget && queryStart > 0 && queryEnd >= queryStart {
		qStr := unsafe.String(&line[queryStart], queryEnd-queryStart)
		if findStringByte(target, '?') < 0 {
			target = target + "?" + qStr
		}
	} else if queryVal != "" && findStringByte(target, '?') < 0 {
		if queryVal[0] == '?' {
			target += queryVal
		} else {
			target += "?" + queryVal
		}
	}
	out.Target = target

	var reqBuf [8192]byte
	wire := reqBuf[:0]
	wire = append(wire, out.Method...)
	wire = append(wire, ' ')
	wire = append(wire, target...)
	wire = append(wire, " HTTP/1.1\r\nHost: access.log\r\n"...)
	if uaVal != "" && !hasCRLFString(uaVal) {
		wire = append(wire, "User-Agent: "...)
		wire = append(wire, uaVal...)
		wire = append(wire, "\r\n"...)
	}
	if refVal != "" && !hasCRLFString(refVal) {
		wire = append(wire, "Referer: "...)
		wire = append(wire, refVal...)
		wire = append(wire, "\r\n"...)
	}
	if reqBodyVal != "" {
		ct := contentType
		if ct == "" {
			trimmed := trimAccessSpaceStr(reqBodyVal)
			if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				ct = "application/json"
			} else {
				ct = "application/x-www-form-urlencoded"
			}
		}
		if !hasCRLFString(ct) {
			wire = append(wire, "Content-Type: "...)
			wire = append(wire, ct...)
			wire = append(wire, "\r\n"...)
		}
		wire = append(wire, "Content-Length: "...)
		wire = strconv.AppendInt(wire, int64(len(reqBodyVal)), 10)
		wire = append(wire, "\r\n\r\n"...)
		wire = append(wire, reqBodyVal...)
	} else {
		wire = append(wire, "\r\n"...)
	}

	var respWire []byte
	var respBuf [4096]byte
	if out.StatusCode > 0 || respBodyVal != "" {
		code := out.StatusCode
		if code <= 0 {
			code = 200
		}
		rw := respBuf[:0]
		rw = append(rw, "HTTP/1.1 "...)
		rw = strconv.AppendInt(rw, int64(code), 10)
		rw = append(rw, " OK\r\n"...)
		if respBodyVal != "" {
			rw = append(rw, "Content-Type: application/json\r\nContent-Length: "...)
			rw = strconv.AppendInt(rw, int64(len(respBodyVal)), 10)
			rw = append(rw, "\r\n\r\n"...)
			rw = append(rw, respBodyVal...)
		} else {
			rw = append(rw, "\r\n"...)
		}
		respWire = rw
	}

	res, derr := d.DetectHTTPExchangeResultInto(wire, respWire, cfg, profile, w, HTTPInputPartial)
	if derr != nil {
		return AccessLogDetection{}, derr
	}
	// Preserve exact access-log modality mask (strip BizModHeaders if only synthetic Host was added).
	if res.Business != nil {
		if uaVal == "" && refVal == "" && contentType == "" {
			res.Business.Modalities &^= BizModHeaders
		}
		if reqBodyVal == "" {
			res.Business.Modalities &^= BizModReqBody
		}
		if respBodyVal == "" {
			res.Business.Modalities &^= BizModRespBody
		}
		out.Business = *res.Business
	} else {
		biz := proto.finalizeBusinessContext()
		out.Business = biz
		if biz.Known() || biz.Modalities != 0 {
			res.Business = &out.Business
		}
	}
	out.Result = res
	return out, nil
}

type accessLogSink struct {
	line    []byte
	onField func(ragel.FlowOutput)
}

func (s *accessLogSink) CommitField(o ragel.FlowOutput) {
	if s.onField != nil {
		s.onField(o)
	}
}

func normAliasIdent(s string) string {
	s = trimAccessSpaceStr(s)
	if s == "" {
		return ""
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}

func trimAccessSpaceStr(s string) string {
	lo, hi := 0, len(s)
	for lo < hi && s[lo] <= ' ' {
		lo++
	}
	for hi > lo && s[hi-1] <= ' ' {
		hi--
	}
	return s[lo:hi]
}

func splitAccessRequestLine(s string) (method, uri string) {
	s = trimAccessSpaceStr(s)
	sp := findStringByte(s, ' ')
	if sp <= 0 {
		return "", s
	}
	method = s[:sp]
	rest := trimAccessSpaceStr(s[sp+1:])
	last := -1
	for i := len(rest) - 1; i >= 0; i-- {
		if rest[i] == ' ' {
			last = i
			break
		}
	}
	if last > 0 && len(rest)-last-1 >= 5 && rest[last+1:last+6] == "HTTP/" {
		rest = trimAccessSpaceStr(rest[:last])
	}
	return method, rest
}

func hasCRLFString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' {
			return true
		}
	}
	return false
}

func unescapeJSONLogString(s string) string {
	if findStringByte(s, '\\') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case '"', '\\', '/':
				b = append(b, s[i])
			case 'n':
				b = append(b, '\n')
			case 'r':
				b = append(b, '\r')
			case 't':
				b = append(b, '\t')
			default:
				b = append(b, '\\', s[i])
			}
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}
