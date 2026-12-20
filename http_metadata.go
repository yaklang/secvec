package secvec

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// These grammars apply only to a model hit on a complete HTTP field. Keep
// separators literal and consume the entire value, including optional tails.
var (
	httpHexETag = regexp.MustCompile(`^(?:W/)?"[[:xdigit:]]{8,64}(?:-[[:xdigit:]]{1,16})?"$`)
	traceID     = regexp.MustCompile(`^-?[0-9]{1,3}(?:\$[0-9]{6,12}_[A-Za-z0-9]{6,12})*\$[0-9]{6,12}_[A-Za-z0-9_-]{24,64}-[0-9]+[a-z][0-9]+$`)

	// Visit ID, millisecond clock, counters and a collector host/path.
	visitCounters = regexp.MustCompile(`^(?:[[:xdigit:]]{16,64}\|)?[A-Za-z0-9]{3,12}\|[0-9]{13}\|[0-9]{1,6}\|[0-9]{1,2}\|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[A-Za-z0-9_-]+)+$`)
	visitTimes    = regexp.MustCompile(`^[0-9]{13}\|[0-9]+\|[0-9]{13}\|\|$`)
	visitorToken  = regexp.MustCompile(`^id:[0-9]{3}-[A-Z]{3}-[0-9]{3}&token:_mch-(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}-[0-9]{13}-[0-9]+$`)
	// Alternating metric names and values, with an initial numeric visitor
	// identifier. Each optional expiry is a Unix timestamp.
	visitorMetrics  = regexp.MustCompile(`^-?[0-9]{8,10}(?:\|(?:MC[A-Z]+|vVersion)(?:-[0-9]{10}s?)?\|[A-Za-z0-9_.-]+){4,}$`)
	sessionMetrics  = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*:[[:xdigit:]]{16,64}(?:\$[A-Za-z_][A-Za-z_0-9]*:[A-Za-z0-9_.-]+(?:;exp-(?:session|[0-9]{13}))?){3,}$`)
	metricClock     = regexp.MustCompile(`^[0-9]+\$[0-9]{10}:[0-9]+\.[0-9]+::$`)
	preferenceFlags = regexp.MustCompile(`^\{"[A-Za-z][A-Za-z0-9_-]*":(?:true|false)(?:,"[A-Za-z][A-Za-z0-9_-]*":(?:true|false))+\}$`)
)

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
			return httpHexETag.MatchString(p.Value)
		case "x-dtpc":
			return traceID.MatchString(p.Value)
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
	keys := bytes.ToLower(body)
	if bytes.Count(keys, []byte(`"entries"`)) != 1 || bytes.Count(keys, []byte(`"reporter"`)) != 1 ||
		bytes.Count(keys, []byte(`"server_ip"`)) != len(report.Entries) ||
		bytes.Count(keys, []byte(`"url"`)) != len(report.Entries) ||
		bytes.Count(keys, []byte(`"was_proxied"`)) != len(report.Entries) {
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
	// The alphabet below already excludes key delimiters.
	if name == "" || reservedHTTPKey([]byte(name)) {
		return false
	}
	allowOrg := loc == LocCookie
	var prefixes uint16
	for i := 0; i < len(name); i++ {
		c := name[i]
		prefixes = advanceKeyPrefixes(prefixes, httpKeySymbols[c].positions)
		if prefixes&keyWords != 0 {
			return false
		}
		if isASCIIAlphaByte(c) || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' {
			continue
		}
		if allowOrg && i > 0 && i+3 < len(name) && name[i:i+3] == "%40" {
			allowOrg = false
			i += 2
			continue
		}
		return false
	}
	return true
}

func isMetricCookie(value string) bool {
	switch {
	case len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"':
		id := value[1 : len(value)-1]
		return id == "" || (len(id) >= 16 && len(id) <= 64 && isAllHexBytes([]byte(id)))
	case strings.Contains(value, "|"):
		return visitCounters.MatchString(value) || visitTimes.MatchString(value) || visitorMetrics.MatchString(value)
	case strings.Contains(value, "$"):
		return traceID.MatchString(value) || sessionMetrics.MatchString(value) || metricClock.MatchString(value)
	case strings.HasPrefix(value, "id:"):
		return visitorToken.MatchString(value)
	case strings.HasPrefix(value, "{"):
		return preferenceFlags.MatchString(value)
	case len(value) == 5 && value[:2] == "[[" && value[3:] == "]]":
		return isASCIIAlphaByte(value[2])
	}
	return false
}

// Accept only a complete identifier containing an escaped UTF-8 Latin letter.
// Invalid UTF-8 decodes to RuneError and is left for the model to judge.
func isEncodedLatinIdentifier(raw string) bool {
	if len(raw) > 128 || (!strings.Contains(raw, "%C3%") && !strings.Contains(raw, "%c3%")) {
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
