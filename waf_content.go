package secvec

import (
	"html"
	"net/netip"
	"strings"
)

// DimWAFContent is the width of the ingress content view. Coordinates summarize
// the request target and body, independent of route names, hosts and client IDs.
const DimWAFContent = 40

// Ordered as in WAFContentDimensions. Signals from different fields are pooled
// by maximum, so the same evidence in a path, query or body has the same meaning.
var wafContentNames = [DimWAFContent]string{
	"absolute_uri", "public_dns_uri", "nonpublic_uri", "ip_literal_uri",
	"uri_with_port", "uri_userinfo", "non_http_uri", "nested_uri",
	"long_dns_label", "mixed_alnum_dns_label", "dns_label_length", "dns_label_count",
	"uri_count", "destination_field", "percent_decoding", "html_entity_decoding",
	"markup_element", "end_tag", "element_attribute", "event_attribute",
	"active_element", "embedded_element", "script_uri", "dom_api",
	"markup_boundary_quote", "element_count", "attribute_count", "angle_count",
	"json_structure", "form_structure", "plain_word_run", "encoded_byte_fraction",
	"parent_path_component", "sql_clause_pair", "template_syntax", "shell_operator",
	"quoted_text", "control_byte", "syntax_density", "long_value",
}

// WAFContentDimensions returns the ordered column names of the content view.
func WAFContentDimensions() [DimWAFContent]string { return wafContentNames }

// EmbedWAFContent measures syntax in the normalized target and request body.
// URL analysis is lexical and does not resolve hosts or make network requests.
func EmbedWAFContent(method, target, contentType string, body []byte) ([DimWAFContent]float32, error) {
	var v [DimWAFContent]float32
	target, _, err := wafRequestFields(method, target, contentType)
	if err != nil {
		return v, err
	}
	return contentVector(target, body), nil
}

func contentVector(target string, body []byte) [DimWAFContent]float32 {
	var v [DimWAFContent]float32
	measureWAFContent(target, &v)
	if len(body) > 0 {
		measureWAFContent(string(body), &v)
	}
	return v
}

func wafScaled(v *[DimWAFContent]float32, i, n, cap int) {
	x := float32(min(n, cap)) / float32(cap)
	if x > v[i] {
		v[i] = x
	}
}

func wafUnescape(s string) (string, int) {
	first := strings.IndexByte(s, '%')
	if first < 0 {
		return s, 0
	}
	var out strings.Builder
	out.Grow(len(s))
	out.WriteString(s[:first])
	count := 0
	for i := first; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			a, oa := hexValByte(s[i+1])
			b, ob := hexValByte(s[i+2])
			if oa && ob {
				out.WriteByte(a<<4 | b)
				i += 2
				count++
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String(), count
}

func wafAlpha(c byte) bool   { return c >= 'a' && c <= 'z' }
func wafDigit(c byte) bool   { return c >= '0' && c <= '9' }
func wafDNSByte(c byte) bool { return wafAlpha(c) || wafDigit(c) || c == '-' || c == '.' }
func wafSpace(c byte) bool   { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func wafHost(host string, v *[DimWAFContent]float32, inURI bool) {
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return
	}
	if inURI {
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			v[3] = 1
			addr = addr.Unmap()
			if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
				v[2] = 1
			}
			return
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		if inURI {
			v[2] = 1
		}
		return
	}
	last := strings.LastIndexByte(host, '.')
	if last <= 0 || last == len(host)-1 {
		return
	}
	for i := last + 1; i < len(host); i++ {
		if !wafAlpha(host[i]) {
			return
		}
	}
	if inURI {
		v[1] = 1
	}
	labels := 0
	for host != "" {
		var label string
		label, host, _ = strings.Cut(host, ".")
		labels++
		wafScaled(v, 10, len(label), 64)
		if len(label) < 16 {
			continue
		}
		v[8] = 1
		letters, digits := 0, 0
		for i := 0; i < len(label); i++ {
			if wafAlpha(label[i]) {
				letters++
			} else if wafDigit(label[i]) {
				digits++
			}
		}
		if letters >= 4 && digits >= 3 {
			v[9] = 1
		}
	}
	wafScaled(v, 11, labels, 8)
}

func measureWAFContent(raw string, v *[DimWAFContent]float32) {
	if raw == "" {
		return
	}
	s := raw
	count := 0
	for layer := 1; layer <= 2; layer++ {
		var n int
		s, n = wafUnescape(s)
		if n == 0 {
			break
		}
		count += n
		wafScaled(v, 14, layer, 2)
	}
	wafScaled(v, 31, 256*count/max(len(raw), 1), 64)
	s = strings.ToLower(s)
	if strings.Contains(s, "&#") || strings.Contains(s, "&lt;") || strings.Contains(s, "&gt;") || strings.Contains(s, "&quot;") {
		u := html.UnescapeString(s)
		if u != s {
			v[15] = 1
			s = strings.ToLower(u)
		}
	}
	uris := 0
	for p := 0; p < len(s); {
		offset := strings.Index(s[p:], "://")
		if offset < 0 {
			break
		}
		colon := p + offset
		start := colon
		for start > 0 && wafAlpha(s[start-1]) {
			start--
		}
		p = colon + 3
		if start == colon {
			continue
		}
		end := p
		for end < len(s) && !wafSpace(s[end]) && strings.IndexByte("/?#&<>\"'\\,;})", s[end]) < 0 {
			end++
		}
		if end == p {
			continue
		}
		v[0] = 1
		uris++
		if s[start:colon] != "http" && s[start:colon] != "https" {
			v[6] = 1
		}
		if start > 0 {
			v[7] = 1
		}
		host := s[p:end]
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			v[5] = 1
			host = host[i+1:]
		}
		if i := strings.LastIndexByte(host, ':'); i >= 0 && i > strings.LastIndexByte(host, ']') && i+1 < len(host) {
			allDigits := true
			for j := i + 1; j < len(host); j++ {
				if !wafDigit(host[j]) {
					allDigits = false
					break
				}
			}
			if allDigits {
				v[4] = 1
				host = host[:i]
			}
		}
		wafHost(host, v, true)
	}
	wafScaled(v, 12, uris, 4)
	for _, key := range []string{"url=", "uri=", "redirect=", "callback=", "dest=", "target=", "\"url\"", "\"uri\""} {
		if strings.Contains(s, key) {
			v[13] = 1
			break
		}
	}
	tags, attrs, angles, punct, words, run := 0, 0, 0, 0, 0, 0
	inTag := false
	for i := 0; i < len(s); {
		c := s[i]
		if wafAlpha(c) || wafDigit(c) {
			j := i + 1
			dot := false
			for j < len(s) && wafDNSByte(s[j]) {
				if s[j] == '.' {
					dot = true
				}
				j++
			}
			word := s[i:j]
			if dot && len(word) >= 16 {
				wafHost(word, v, false)
			}
			if len(word) > 2 {
				run++
				words = max(words, run)
			}
			k := j
			for k < len(s) && wafSpace(s[k]) {
				k++
			}
			if k < len(s) && s[k] == '=' && (inTag || strings.HasPrefix(word, "on")) {
				if inTag {
					v[18] = 1
					attrs++
				}
				if strings.HasPrefix(word, "on") && len(word) > 3 {
					v[19] = 1
				}
			}
			i = j
			continue
		}
		if !wafSpace(c) {
			run = 0
		}
		switch c {
		case '<':
			angles++
			punct++
			j := i + 1
			if j < len(s) && s[j] == '/' {
				j++
				if j < len(s) && wafAlpha(s[j]) {
					v[17] = 1
				}
			}
			if j < len(s) && wafAlpha(s[j]) {
				k := j + 1
				for k < len(s) && (wafAlpha(s[k]) || wafDigit(s[k]) || s[k] == '-') {
					k++
				}
				if k < len(s) && (wafSpace(s[k]) || s[k] == '>' || s[k] == '/') {
					v[16] = 1
					tags++
					inTag = true
					switch s[j:k] {
					case "script":
						v[20] = 1
					case "img", "svg", "iframe", "object", "embed", "math":
						v[21] = 1
					}
				}
			}
			if i > 0 && (s[i-1] == '\'' || s[i-1] == '"' || s[i-1] == '>') {
				v[24] = 1
			}
		case '>':
			angles++
			punct++
			inTag = false
		case '\'', '"':
			v[36] = 1
			punct++
		case ';', '|', '&', '=', '(', ')', '{', '}':
			punct++
		default:
			if c < 32 && !wafSpace(c) {
				v[37] = 1
			}
		}
		i++
	}
	if strings.Contains(s, "javascript:") {
		v[22] = 1
	}
	if strings.Contains(s, "document.") || strings.Contains(s, "window.") || strings.Contains(s, "innerhtml") {
		v[23] = 1
	}
	wafScaled(v, 25, tags, 8)
	wafScaled(v, 26, attrs, 8)
	wafScaled(v, 27, angles, 16)
	trim := strings.TrimSpace(s)
	if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
		v[28] = 1
	}
	if strings.Contains(s, "=") && strings.Contains(s, "&") {
		v[29] = 1
	}
	wafScaled(v, 30, words, 12)
	if strings.Contains(s, "../") || strings.Contains(s, "..\\") {
		v[32] = 1
	}
	if (strings.Contains(s, "select") && (strings.Contains(s, "from") || strings.Contains(s, "union"))) ||
		strings.Contains(s, " order by ") || strings.Contains(s, "sleep(") {
		v[33] = 1
	}
	if strings.Contains(s, "{{") || strings.Contains(s, "${") || strings.Contains(s, "<%") {
		v[34] = 1
	}
	if strings.Contains(s, "||") || strings.Contains(s, "&&") || strings.Contains(s, "$(") {
		v[35] = 1
	}
	wafScaled(v, 38, 256*punct/max(len(s), 1), 64)
	wafScaled(v, 39, len(s), 4096)
}

const (
	wafFastContent    = "waf-fast-content-v1"
	wafRequestContent = "waf-request-content-v1"
	wafFastView       = "waf-fast-v1"
	wafContentView    = "waf-content-v1"
)

// The fitted thresholds are conditional on whether the request carries a
// second content signal. Preserve the exact feature indices used at calibration.
func corroboratedWAFContent(v *[DimWAFContent]float32) bool {
	markup := v[16] > 0 || v[19] > 0 || v[22] > 0 || v[23] > 0
	syntax := v[32] > 0 || v[33] > 0 || v[34] > 0 || v[35] > 0
	uri := v[0] > 0 && (v[2] > 0 || v[3] > 0 || v[4] > 0 || v[5] > 0 || v[6] > 0 || v[9] > 0)
	return markup || syntax || uri
}
