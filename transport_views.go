package secvec

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

var transportViewDispositionPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{{ID: 0, Text: "Content-Disposition:"}},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// TransportViewKind identifies one of the 5 canonical HTTP wire encapsulation views
// used during multi-transport boundary data augmentation.
type TransportViewKind string

const (
	ViewBare          TransportViewKind = "bare"
	ViewQueryPercent  TransportViewKind = "query_percent"
	ViewCookieKV      TransportViewKind = "cookie_kv"
	ViewJSONString    TransportViewKind = "json_string"
	ViewMultipartPart TransportViewKind = "multipart_part"
)

// TransportViewVariant holds a projected wire representation of a payload and its view kind.
type TransportViewVariant struct {
	Kind    TransportViewKind `json:"kind"`
	Payload string            `json:"payload"`
}

func encodeCookieSafeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || c == '/' || c == ':':
			b.WriteByte(c)
		case c == ' ':
			b.WriteString("%20")
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}

func encodeJSONObjectView(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	// RFC 8259 optional forward-slash escaping common in PHP/Jackson/analytics serializers
	escaped := strings.ReplaceAll(string(b), "://", `:\/\/`)
	return `{"input":` + escaped + `,"v":1}`
}

// ExpandTransportViews deterministically projects a single boundary payload into up to
// 5 real-world HTTP wire encapsulation views (bare value, URL query %XX, Cookie KV,
// RFC 8259 JSON string-escaped object, and multipart/form-data field body) to eliminate
// parser-layer distribution drift between standalone payloads and live HTTP traffic.
func ExpandTransportViews(payload string) []TransportViewVariant {
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return nil
	}
	out := make([]TransportViewVariant, 0, 5)
	seen := make(map[string]bool, 5)
	add := func(kind TransportViewKind, val string) {
		if val == "" || seen[val] {
			return
		}
		seen[val] = true
		out = append(out, TransportViewVariant{Kind: kind, Payload: val})
	}

	// 1. Bare payload
	add(ViewBare, payload)

	// Skip wrapping huge multi-kilobyte documents (>2KB) into query/cookie views
	if len(payload) <= 2048 {
		// 2. URL Query %XX view
		qEsc := url.QueryEscape(payload)
		if qEsc != payload {
			add(ViewQueryPercent, "q="+qEsc)
		}

		// 3. Cookie KV / double-or-semicolon view
		ckVal := encodeCookieSafeValue(payload)
		add(ViewCookieKV, "s_ctx="+ckVal+"; v=2")
	}

	if len(payload) <= 4096 {
		// 4. JSON string-literal escaped view
		if jv := encodeJSONObjectView(payload); jv != "" {
			add(ViewJSONString, jv)
		}

		// 5. Multipart form-data dissected body / part view
		rawMP := "POST /api/v1/submit HTTP/1.1\r\n" +
			"Host: app.example.com\r\n" +
			"Content-Type: multipart/form-data; boundary=----SecVecBoundary7MA4YWxk\r\n\r\n" +
			"------SecVecBoundary7MA4YWxk\r\n" +
			"Content-Disposition: form-data; name=\"field\"\r\n\r\n" +
			payload + "\r\n" +
			"------SecVecBoundary7MA4YWxk--\r\n"
		fd := DissectHTTP([]byte(rawMP), nil, FlowMeta{})
		addedMP := false
		for _, p := range fd.Params {
			if p.Location == LocBody && p.Name == "field" && strings.TrimSpace(p.Value) != "" {
				// Also test header-framed form-data disposition slice when bare==field
				if p.Value != payload {
					add(ViewMultipartPart, p.Value)
					addedMP = true
				}
				break
			}
		}
		if !addedMP && !transportViewDispositionPlan.HasAnyString(payload) {
			add(ViewMultipartPart, "Content-Disposition: form-data; name=\"payload\"\r\n\r\n"+payload)
		}
	}

	return out
}

// ExpandVerifiedTransportSamples expands a labeled boundary payload across the 5 wire
// encapsulation views and filters out any view whose feature vector violates class hygiene
// (e.g. a benign wrapper losing suppression and firing multi-primitive attack confirmation,
// or an attack wrapper losing all exploit/evasion primitives).
func ExpandVerifiedTransportSamples(label, payload, groupKey string, hardNeg bool) []TransportViewVariant {
	meta := LookupClassMeta(label)
	if meta.Name == "" || meta.Name == ClassUnknownUnclassified {
		return nil
	}
	rawViews := ExpandTransportViews(payload)
	kept := make([]TransportViewVariant, 0, len(rawViews))
	for _, tv := range rawViews {
		if tv.Kind == ViewBare {
			kept = append(kept, tv)
			continue
		}
		// Multipart header wrapper adds CRLF + header syntax; only apply raw multipart framing
		// when testing attacks or structured/config blocks where header framing does not spoof CRLF splits.
		v := EmbedPayload2xString(tv.Payload)
		if meta.IsAttack {
			if v[Dim2xSuppressSafeURI] > 0.50 || v[Dim2xSuppressCleanStruct] > 0.65 || v[DimCrawlerBotSignal] >= 0.70 {
				continue
			}
			var maxAtk float32
			for d := DimPrimSQLDML; d <= DimPrimPromptInj; d++ {
				if v[d] > maxAtk {
					maxAtk = v[d]
				}
			}
			for d := Dim2xSubSQLiUnionStack; d <= Dim2xFormatProtoAnomaly; d++ {
				if v[d] > maxAtk {
					maxAtk = v[d]
				}
			}
			for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
				if v[d] > maxAtk {
					maxAtk = v[d]
				}
			}
			if v[DimReconScannerSignal] > maxAtk {
				maxAtk = v[DimReconScannerSignal]
			}
			if v[DimEvasionUnicodeSplit] > maxAtk {
				maxAtk = v[DimEvasionUnicodeSplit]
			}
			if maxAtk < 0.28 && v[DimNestedEncodeDepth] < 0.45 {
				continue
			}
		} else {
			if v[Dim2xMultiPrimConfirm] > 0.38 ||
				v[Dim2xSubCRLFHeaderSplit] >= 0.45 ||
				v[DimPrimPromptInj] >= 0.40 ||
				v[Dim2xSubJNDILookup] >= 0.45 ||
				v[DimPrimXXEEntity] >= 0.45 ||
				v[DimPrimWebShellCode] >= 0.55 {
				continue
			}
		}
		_ = groupKey
		_ = hardNeg
		kept = append(kept, tv)
	}
	return kept
}
