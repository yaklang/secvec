package secvec

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const (
	brKeyEntries = iota
	brKeyReporter
	brKeyServerIP
	brKeyURL
	brKeyWasProxied
)

var (
	browserReportKeyCountPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: brKeyEntries, Text: `"entries"`, FoldASCII: true},
				{ID: brKeyReporter, Text: `"reporter"`, FoldASCII: true},
				{ID: brKeyServerIP, Text: `"server_ip"`, FoldASCII: true},
				{ID: brKeyURL, Text: `"url"`, FoldASCII: true},
				{ID: brKeyWasProxied, Text: `"was_proxied"`, FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	metricCookiePrefixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "id:"},
				{ID: 1, Text: "{"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

// These grammars apply only to a model hit on a complete HTTP field.
// Consume ASCII byte spans directly from the original string.
type metadataText string

type metadataClass uint8

const (
	mdDigit metadataClass = 1 << iota
	mdUpper
	mdLower
	mdHex
	mdDash
	mdUnder
	mdDot

	mdAlpha = mdUpper | mdLower
	mdAlnum = mdAlpha | mdDigit
	mdToken = mdAlnum | mdUnder | mdDash
	mdValue = mdToken | mdDot
)

var metadataClasses = func() (classes [256]metadataClass) {
	for i := range classes {
		c := byte(i)
		switch {
		case '0' <= c && c <= '9':
			classes[i] = mdDigit
		case 'A' <= c && c <= 'Z':
			classes[i] = mdUpper
		case 'a' <= c && c <= 'z':
			classes[i] = mdLower
		case c == '-':
			classes[i] = mdDash
		case c == '_':
			classes[i] = mdUnder
		case c == '.':
			classes[i] = mdDot
		}
		if isHexChar(c) {
			classes[i] |= mdHex
		}
	}
	return
}()

func (s *metadataText) take(literal string) bool {
	if len(*s) < len(literal) || string((*s)[:len(literal)]) != literal {
		return false
	}
	*s = (*s)[len(literal):]
	return true
}

// A zero upper bound means unbounded. Failure leaves the cursor in place.
func (s *metadataText) span(class metadataClass, low, high int) bool {
	v := *s
	if high == 0 || high > len(v) {
		high = len(v)
	}
	n := 0
	for n < high && metadataClasses[v[n]]&class != 0 {
		n++
	}
	if n < low {
		return false
	}
	*s = v[n:]
	return true
}

func matchHTTPHexETag(value string) bool {
	s := metadataText(value)
	s.take("W/")
	return s.take("\"") && s.span(mdHex, 8, 64) &&
		(!s.take("-") || s.span(mdHex, 1, 16)) && s == "\""
}

func matchTraceID(value string) bool {
	s := metadataText(value)
	s.take("-")
	if !s.span(mdDigit, 1, 3) {
		return false
	}
	for s.take("$") {
		if !s.span(mdDigit, 6, 12) || !s.take("_") {
			return false
		}
		payload := s
		if s.span(mdAlnum, 6, 12) && len(s) > 0 && s[0] == '$' {
			continue
		}
		// Only the final payload allows dashes. Its suffix contains none.
		i := len(payload) - 1
		for i >= 0 && payload[i] != '-' {
			i--
		}
		return i >= 24 && i <= 64 && payload.span(mdToken, i, i) && payload.take("-") &&
			payload.span(mdDigit, 1, 0) && payload.span(mdLower, 1, 1) &&
			payload.span(mdDigit, 1, 0) && payload == ""
	}
	return false
}

// The final label must contain at least two letters and no digits or dashes.
func (s *metadataText) host() bool {
	for labels := 0; ; labels++ {
		label := *s
		if !s.span(mdAlnum|mdDash, 1, 0) {
			return false
		}
		if !s.take(".") {
			n := len(label) - len(*s)
			return labels > 0 && n >= 2 && label.span(mdAlpha, n, n)
		}
	}
}

func matchVisitCounters(value string) bool {
	s := metadataText(value)
	// The optional hex field and the visit ID have disjoint lengths.
	if s.span(mdHex, 16, 64) && !s.take("|") {
		return false
	}
	if !s.span(mdAlnum, 3, 12) || !s.take("|") || !s.span(mdDigit, 13, 13) ||
		!s.take("|") || !s.span(mdDigit, 1, 6) || !s.take("|") ||
		!s.span(mdDigit, 1, 2) || !s.take("|") || !s.host() {
		return false
	}
	for {
		if !s.take("/") || !s.span(mdToken, 1, 0) {
			return false
		}
		if s == "" {
			return true
		}
	}
}

func matchVisitTimes(value string) bool {
	s := metadataText(value)
	return s.span(mdDigit, 13, 13) && s.take("|") && s.span(mdDigit, 1, 0) &&
		s.take("|") && s.span(mdDigit, 13, 13) && s == "||"
}

// Strip a numeric suffix from the right so dashes in host labels stay intact.
func (s *metadataText) stripNumber(width int) bool {
	v := *s
	i := len(v)
	for i > 0 && metadataClasses[v[i-1]]&mdDigit != 0 {
		i--
	}
	if i == 0 || i == len(v) || v[i-1] != '-' || width != 0 && len(v)-i != width {
		return false
	}
	*s = v[:i-1]
	return true
}

func matchVisitorToken(value string) bool {
	s := metadataText(value)
	return s.take("id:") && s.span(mdDigit, 3, 3) && s.take("-") && s.span(mdUpper, 3, 3) &&
		s.take("-") && s.span(mdDigit, 3, 3) && s.take("&token:_mch-") &&
		s.stripNumber(0) && s.stripNumber(13) && s.host() && s == ""
}

func matchVisitorMetrics(value string) bool {
	s := metadataText(value)
	s.take("-")
	if !s.span(mdDigit, 8, 10) {
		return false
	}
	pairs := 0
	for s.take("|") {
		if !s.take("vVersion") && !(s.take("MC") && s.span(mdUpper, 1, 0)) {
			return false
		}
		if s.take("-") {
			if !s.span(mdDigit, 10, 10) {
				return false
			}
			s.take("s")
		}
		if !s.take("|") || !s.span(mdValue, 1, 0) {
			return false
		}
		pairs++
	}
	return pairs >= 4 && s == ""
}

func (s *metadataText) key() bool {
	return s.span(mdAlpha|mdUnder, 1, 1) && s.span(mdAlnum|mdUnder, 0, 0) && s.take(":")
}

func matchSessionMetrics(value string) bool {
	s := metadataText(value)
	if !s.key() || !s.span(mdHex, 16, 64) {
		return false
	}
	pairs := 0
	for s.take("$") {
		if !s.key() || !s.span(mdValue, 1, 0) {
			return false
		}
		if s.take(";exp-") && !s.take("session") && !s.span(mdDigit, 13, 13) {
			return false
		}
		pairs++
	}
	return pairs >= 3 && s == ""
}

func matchMetricClock(value string) bool {
	s := metadataText(value)
	return s.span(mdDigit, 1, 0) && s.take("$") && s.span(mdDigit, 10, 10) &&
		s.take(":") && s.span(mdDigit, 1, 0) && s.take(".") && s.span(mdDigit, 1, 0) && s == "::"
}

func matchPreferenceFlags(value string) bool {
	s := metadataText(value)
	if !s.take("{") {
		return false
	}
	for count := 1; ; count++ {
		if !s.take("\"") || !s.span(mdAlpha, 1, 1) || !s.span(mdToken, 0, 0) ||
			!s.take("\":") || !(s.take("true") || s.take("false")) {
			return false
		}
		if !s.take(",") {
			return count >= 2 && s == "}"
		}
	}
}

type httpMetadata struct {
	found         bool
	reportChecked bool
	reportProxy   string
}

func (m *httpMetadata) matches(p *ParamSlot, label string, fd *FlowDissection, rawReq []byte) bool {
	// Limit metadata matching to complete fields, excluding synthetic
	// payloads and legacy aggregate slots.
	if p.Name == "_overflow" || p.Name == "_body" || p.Name == "_raw" || len(p.Name) > 128 ||
		len(p.Value) == 0 || len(p.Value) > 1024 {
		return false
	}
	if p.Location == LocBody && p.Name == "server_ip" && label == ClassSSRF {
		if !m.reportChecked {
			m.reportProxy = browserReportProxy(fd, rawReq)
			m.reportChecked = true
		}
		return p.Value == m.reportProxy
	}
	v := &p.Vec2x
	if maxParamSlotAttack(v) != 0 || v[DimReconScannerSignal] != 0 || v[DimEvasionUnicodeSplit] != 0 ||
		v[Dim2xMultiPrimConfirm] != 0 || v[Dim2xShortProbeRisk] != 0 {
		return false
	}
	switch p.Location {
	case LocHeader:
		switch p.Name {
		case "if-modified-since", "if-unmodified-since", "if-range":
			const format = "Mon, 02 Jan 2006 15:04:05 GMT"
			if len(p.Value) == len(format) {
				_, err := time.Parse(format, p.Value)
				return err == nil
			}
		case "if-none-match", "if-match":
			return matchHTTPHexETag(p.Value)
		case "x-dtpc":
			return matchTraceID(p.Value)
		}
	case LocCookie:
		value, err := url.PathUnescape(p.Value)
		return err == nil && isMetricCookie(value) && isMetadataKey(p.Name, p.Location)
	case LocQuery, LocBody:
		if p.Location == LocBody {
			contentType, _, _ := strings.Cut(fd.ContentType, ";")
			if strings.TrimSpace(contentType) != "application/x-www-form-urlencoded" {
				return false
			}
		}
		return isEncodedLatinIdentifier(p.Value) && isMetadataKey(p.Name, p.Location)
	}
	return false
}

// Chromium domain-reliability beacons record the local proxy used by a
// completed request. Resolve only that literal address. The reported URL
// and every other parameter still get their own verdicts.
func browserReportProxy(fd *FlowDissection, rawReq []byte) string {
	if fd.Method != "POST" || len(rawReq) > 16<<10 {
		return ""
	}
	media, params, err := mime.ParseMediaType(fd.ContentType)
	if err != nil || media != "application/json" || (len(params) > 0 && (len(params) != 1 || params["charset"] != "utf-8")) {
		return ""
	}
	_, body := splitHTTPHeadBody(rawReq)
	if bytes.IndexByte(body, '\\') >= 0 || !utf8.Valid(body) {
		return ""
	}
	var report struct {
		Reporter string `json:"reporter"`
		Entries  []struct {
			ServerIP      string  `json:"server_ip"`
			WasProxied    bool    `json:"was_proxied"`
			URL           string  `json:"url"`
			Status        string  `json:"status"`
			Protocol      string  `json:"protocol"`
			Age           *uint64 `json:"request_age_ms"`
			Elapsed       *uint64 `json:"request_elapsed_ms"`
			NetworkChange *bool   `json:"network_changed"`
			SampleRate    float64 `json:"sample_rate"`
			ResponseCode  int     `json:"http_response_code"`
			QuicBroken    bool    `json:"quic_broken"`
			Failure       *struct {
				Error string `json:"custom_error"`
			} `json:"failure_data"`
		} `json:"entries"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&report) != nil || len(bytes.TrimSpace(body[dec.InputOffset():])) != 0 ||
		report.Reporter != "chrome" || len(report.Entries) == 0 {
		return ""
	}
	// Reject ambiguous bindings, including duplicate addresses. Only the
	// unescaped field names emitted by the browser are recognized.
	var keyCounts [5]int
	browserReportKeyCountPlan.CountEach(body, keyCounts[:])
	if keyCounts[brKeyEntries] != 1 || keyCounts[brKeyReporter] != 1 ||
		keyCounts[brKeyServerIP] != len(report.Entries) ||
		keyCounts[brKeyURL] != len(report.Entries) ||
		keyCounts[brKeyWasProxied] != len(report.Entries) {
		return ""
	}
	proxy := report.Entries[0].ServerIP
	addr, err := netip.ParseAddrPort(proxy)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return ""
	}
	for _, entry := range report.Entries {
		target, err := url.ParseRequestURI(entry.URL)
		if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
			!entry.WasProxied || entry.ServerIP != proxy ||
			entry.Age == nil || entry.Elapsed == nil || entry.NetworkChange == nil ||
			entry.Status == "" || entry.Protocol == "" || entry.SampleRate <= 0 || entry.SampleRate > 1 {
			return ""
		}
	}
	return proxy
}

// A suspicious key can be part of the embedded bytes even though Value
// contains just the right hand side. Permit one escaped @ between identifiers
// in organization-scoped cookie names.
func isMetadataKey(name string, loc ParamLocation) bool {
	var join byte
	if loc == LocCookie {
		join = '@'
	}
	f, ok := vecplan.MetadataNames().Identifier([]byte(name), join)
	return ok && !f.Exact && !f.Contains
}

func isMetricCookie(value string) bool {
	switch {
	case len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"':
		id := value[1 : len(value)-1]
		return id == "" || (len(id) >= 16 && len(id) <= 64 && isAllHexBytes([]byte(id)))
	case strings.IndexByte(value, '|') >= 0:
		return matchVisitCounters(value) || matchVisitTimes(value) || matchVisitorMetrics(value)
	case strings.IndexByte(value, '$') >= 0:
		return matchTraceID(value) || matchSessionMetrics(value) || matchMetricClock(value)
	case metricCookiePrefixPlan.MatchPrefixString(value)&(1<<0) != 0:
		return matchVisitorToken(value)
	case metricCookiePrefixPlan.MatchPrefixString(value)&(1<<1) != 0:
		return matchPreferenceFlags(value)
	case len(value) == 5 && value[:2] == "[[" && value[3:] == "]]":
		return isASCIIAlphaByte(value[2])
	}
	return false
}

func hasEncodedLatinPct(s string) bool {
	for i := 0; i+3 < len(s); {
		rel := strings.IndexByte(s[i:len(s)-3], '%')
		if rel < 0 {
			return false
		}
		j := i + rel
		if (s[j+1] == 'c' || s[j+1] == 'C') && s[j+2] == '3' && s[j+3] == '%' {
			return true
		}
		i = j + 1
	}
	return false
}

// Accept only a complete identifier containing an escaped UTF-8 Latin letter.
// Invalid UTF-8 decodes to RuneError and is left for the model to judge.
func isEncodedLatinIdentifier(raw string) bool {
	if len(raw) > 128 || !hasEncodedLatinPct(raw) {
		return false
	}
	value, err := url.PathUnescape(raw)
	if err != nil {
		return false
	}
	hasAccent := false
	for _, r := range value {
		switch {
		case r >= 'À' && r <= 'ÿ' && r != '×' && r != '÷':
			hasAccent = true
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return hasAccent
}
