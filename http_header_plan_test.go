package secvec

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
)

func TestRequestHeaderPlan(t *testing.T) {
	var buf [48]byte
	for i, name := range requestHeaderKeys[1:] {
		// A prefix recognizer may replace case folding only at the exact
		// wire separator. A malformed key still needs the old validation.
		for _, key := range []string{string(name), strings.ToUpper(string(name)), string(name) + " ", " " + string(name), "\t" + string(name), string(name) + "-extra", string(name) + "\x00"} {
			line := []byte(key + ": sample: text")
			colon, raw, low, valid := headerNameBytes(line, &buf)
			id, n := httpplan.RequestHeaderPlan().Prefix(line)
			if !valid || !bytes.Equal(low, name) {
				if id != 0 || n != 0 {
					t.Fatalf("inexact header %d classified", i)
				}
				continue
			}
			if int(id) != i+1 || n != colon+1 || !bytes.Equal(line[:n-1], raw) || !bytes.Equal(low, requestHeaderKeys[id]) {
				t.Fatalf("incorrect header identity %d", i)
			}
		}
	}
	for _, name := range httpplan.RequestParameterKeys() {
		key := []byte(name)
		if kind, _ := classifyTrustHeader(key); kind != httpplan.TrustHeaderNone {
			t.Fatalf("parameter-only key %s has a trust role", name)
		}
		for i := 0; i < 256; i++ {
			v := []byte{'a', byte(i), 'b'}
			if isNonTrivialHeaderBytes(key, v) != headerParameterDelimiters.Contains(v) {
				t.Fatalf("parameter-only key %s changed admission at byte %d", name, i)
			}
		}
	}
}

func TestAcceptRangePlan(t *testing.T) {
	for _, tt := range []struct {
		s    string
		want bool
	}{
		{"*/*", true}, {"*/plain", false}, {"TEXT/*;Q=0.5, image/webp", true},
		{" \tapplication/ld+json \t; q=0.01", true},
		{"application/signed-exchange;v=b3;q=0.9", true},
		{`video/mp4;codecs="avc1.123, mp4a.40.2";q=1.000, audio/*`, true},
		{"audio/wave; codecs='a,b'", true}, {"video/x;codecs='a,b", false},
		{"video/x;codecs='a,,b'", false}, {"text/html;codecs=alpha", false},
		{"text/" + strings.Repeat("a", 127), true}, {"text/" + strings.Repeat("x", 128), false},
		{"model/x_+.-01", true}, {"image/.png", false}, {"text/\xff", false},
		{"text/ plain", false}, {"text/html extra", false}, {"text/*;q=1.01", false},
		{"text/html,", false}, {"text/html,,text/plain", false}, {"text/html\n", false},
	} {
		if got := isAcceptNegotiation([]byte(tt.s)); got != tt.want {
			t.Errorf("range %q: %v", tt.s, got)
		}
	}
}

func TestResponseHeaderPlan(t *testing.T) {
	var dst [48]byte
	for i, entry := range responseHeaderKeys[1:] {
		line := []byte(strings.ToUpper(string(entry.low)) + ": text")
		id, n := httpplan.ResponseHeaderPlan().Prefix(line)
		size, hash := responseHeaderTokens.Prefix(line, dst[:])
		if int(id) != i+1 || size != n || n != len(entry.low)+1 || !bytes.Equal(entry.low, dst[:n-1]) || hash != entry.hash {
			t.Fatalf("invalid projected response header %d", i)
		}
		var want, got httpTokenSketch
		want.addPrefixLowerBytes("RH:", line[:n-1])
		got.recordHash(hash)
		if want != got {
			t.Fatalf("sketch mismatch %d", i)
		}
	}
	for _, name := range []string{"", "X-Field", "X-Two ", "X-More\t", " x", "naïve", strings.Repeat("x", 48), strings.Repeat("y", 49)} {
		raw := []byte(name + ": 1")
		n, h := responseHeaderTokens.Prefix(raw, dst[:])
		if n != 0 {
			var want, got httpTokenSketch
			want.addPrefixLowerBytes("RH:", raw[:n-1])
			got.recordHash(h)
			if !httpFieldName(raw[:n-1]) || n != len(name)+1 || got != want {
				t.Fatalf("invalid field projection at length %d", len(name))
			}
		} else if httpFieldName([]byte(name)) && len(name) <= len(dst) {
			t.Fatalf("missed bounded field at length %d", len(name))
		}
	}
}

func TestHTTPMediaHeaderFacts(t *testing.T) {
	tests := []string{"", "APPLICATION/JSON", "Multipart/FoRm-DaTa; Boundary=s", "multipart/mixed; boundary=--", "application/octet-STReam", "text/plain; x=multipart/;sub=octet-stream", "MULTIPART/RELATED; BOUNDARY=\"--\"", "x=y, multipart/mixed; BOUNDARY=--z", "a\x00b boundary=", strings.Repeat("x", 125) + "boundary=--"}
	for _, v := range tests {
		raw := []byte(v)
		f := uint64(declaredMedia(v))
		for bit, pattern := range []string{"multipart/", "octet-stream", "boundary=", "boundary=--"} {
			if (f&(1<<bit) != 0) != containsMIMEFoldASCII(raw, pattern) {
				t.Fatalf("incorrect content type fact %d at length %d", bit, len(v))
			}
		}
	}
}

func TestHTTPResponseStatusField(t *testing.T) {
	for _, status := range []string{"", "200", "HTTP/1.1 200 OK", "HTTP/2   204", "HTTP/3\t400", " 302", "1 6000", "HTTP/1.1   2", strings.Repeat("V", 200) + " 299", "HTTP/1.1 30\r\nX-Next: 4", "HTTP/1.1 201\r\r\nX-Next: 2"} {
		for _, end := range []string{"", "\r", "\r\n", "\n", "\r\r\n"} {
			raw := []byte(status + end)
			line, rest := nextHTTPLine(raw)
			var e ragel.StartLine
			_, tail := httpplan.Start().Split(raw, true, &e)
			if e.Code != parseStatusCode(line) || !bytes.Equal(rest, tail) || (rest == nil) != (tail == nil) {
				t.Fatalf("status mismatch length %d", len(raw))
			}
		}
	}
}

// Independent spelling oracles retained for migration checks.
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
	f := requestHeaderTokens.Header(line, dst[:], false)
	return f.Delimiter, f.Raw, f.Lower, f.Valid
}

var requestHeaderTokens = ragel.CompileFoldedTokenPlan(':', lowerHTTPToken, "H:")
var requestHeaderKeys = func() [][]byte {
	out := [][]byte{nil}
	for i := uint16(1); httpplan.RequestHeaderPlan().Name(i) != ""; i++ {
		out = append(out, []byte(httpplan.RequestHeaderPlan().Name(i)))
	}
	return out
}()

type responseHeaderKey struct {
	low  []byte
	hash uint64
}

var responseHeaderKeys = func() []responseHeaderKey {
	names := []string{
		"content-type", "content-encoding", "transfer-encoding", "www-authenticate", "set-cookie",
		"location", "content-disposition", "content-length", "content-language", "date",
		"server", "cache-control", "pragma", "expires", "last-modified", "etag", "age",
		"accept-ranges", "vary", "connection", "content-security-policy",
		"strict-transport-security", "x-frame-options", "x-content-type-options",
		"access-control-allow-origin", "x-request-id", "referrer-policy", "via",
	}
	keys := make([]responseHeaderKey, len(names)+1)
	for i, name := range names {
		var buf [48]byte
		n, hash := responseHeaderTokens.Prefix([]byte(name+":"), buf[:])
		if n != len(name)+1 || string(buf[:n-1]) != name {
			panic("secvec: invalid response header declaration")
		}
		keys[i+1] = responseHeaderKey{low: []byte(name), hash: hash}
	}
	return keys
}()

var responseHeaderTokens = ragel.CompileFoldedTokenPlan(':', lowerHTTPToken, "RH:")

func classifyTrustHeader(kLow []byte) (httpplan.TrustHeaderKind, string) {
	if len(kLow) < 6 {
		return httpplan.TrustHeaderNone, ""
	}
	switch kLow[0] {
	case 'x':
		if kLow[1] != '-' {
			return httpplan.TrustHeaderNone, ""
		}
	case 'f', 't':
	case 'c':
		if kLow[1] != 'f' && kLow[1] != 'l' {
			return httpplan.TrustHeaderNone, ""
		}
	default:
		return httpplan.TrustHeaderNone, ""
	}
	switch string(kLow) {
	case "x-forwarded-for":
		return httpplan.TrustHeaderIPChain, "x-forwarded-for"
	case "x-forwarded":
		return httpplan.TrustHeaderIPChain, "x-forwarded"
	case "forwarded-for":
		return httpplan.TrustHeaderIPChain, "forwarded-for"
	case "x-real-ip":
		return httpplan.TrustHeaderSingleIP, "x-real-ip"
	case "true-client-ip":
		return httpplan.TrustHeaderSingleIP, "true-client-ip"
	case "cf-connecting-ip":
		return httpplan.TrustHeaderSingleIP, "cf-connecting-ip"
	case "cf-connecting-ipv6":
		return httpplan.TrustHeaderSingleIP, "cf-connecting-ipv6"
	case "fastly-client-ip":
		return httpplan.TrustHeaderSingleIP, "fastly-client-ip"
	case "x-client-ip":
		return httpplan.TrustHeaderSingleIP, "x-client-ip"
	case "x-cluster-client-ip":
		return httpplan.TrustHeaderSingleIP, "x-cluster-client-ip"
	case "x-appengine-user-ip":
		return httpplan.TrustHeaderSingleIP, "x-appengine-user-ip"
	case "x-azure-clientip":
		return httpplan.TrustHeaderSingleIP, "x-azure-clientip"
	case "x-azure-socketip":
		return httpplan.TrustHeaderSingleIP, "x-azure-socketip"
	case "x-envoy-external-address":
		return httpplan.TrustHeaderSingleIP, "x-envoy-external-address"
	case "x-custom-ip-authorization":
		return httpplan.TrustHeaderBypassIP, "x-custom-ip-authorization"
	case "x-originating-ip":
		return httpplan.TrustHeaderBypassIP, "x-originating-ip"
	case "x-remote-ip":
		return httpplan.TrustHeaderBypassIP, "x-remote-ip"
	case "x-remote-addr":
		return httpplan.TrustHeaderBypassIP, "x-remote-addr"
	case "client-ip":
		return httpplan.TrustHeaderBypassIP, "client-ip"
	case "forwarded":
		return httpplan.TrustHeaderForwarded7239, "forwarded"
	case "x-forwarded-host":
		return httpplan.TrustHeaderForwardedHost, "x-forwarded-host"
	case "x-host":
		return httpplan.TrustHeaderForwardedHost, "x-host"
	case "x-original-host":
		return httpplan.TrustHeaderForwardedHost, "x-original-host"
	case "x-http-host-override":
		return httpplan.TrustHeaderForwardedHost, "x-http-host-override"
	case "x-forwarded-server":
		return httpplan.TrustHeaderForwardedHost, "x-forwarded-server"
	case "x-original-url":
		return httpplan.TrustHeaderRouteOverride, "x-original-url"
	case "x-rewrite-url":
		return httpplan.TrustHeaderRouteOverride, "x-rewrite-url"
	case "x-override-url":
		return httpplan.TrustHeaderRouteOverride, "x-override-url"
	case "x-forwarded-uri":
		return httpplan.TrustHeaderRouteOverride, "x-forwarded-uri"
	case "x-forwarded-path":
		return httpplan.TrustHeaderRouteOverride, "x-forwarded-path"
	case "x-invoke-path":
		return httpplan.TrustHeaderRouteOverride, "x-invoke-path"
	case "x-http-method-override":
		return httpplan.TrustHeaderMethodOverride, "x-http-method-override"
	case "x-http-method":
		return httpplan.TrustHeaderMethodOverride, "x-http-method"
	case "x-method-override":
		return httpplan.TrustHeaderMethodOverride, "x-method-override"
	case "x-original-method":
		return httpplan.TrustHeaderMethodOverride, "x-original-method"
	case "x-forwarded-method":
		return httpplan.TrustHeaderMethodOverride, "x-forwarded-method"
	default:
		return httpplan.TrustHeaderNone, ""
	}
}

func isLegacyScannedTrustHeader(name string) bool {
	switch name {
	case "x-forwarded-for", "x-real-ip", "x-client-ip", "x-custom-ip-authorization",
		"true-client-ip", "x-original-url", "x-rewrite-url", "x-override-url":
		return true
	}
	return false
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

func TestCompiledHeaderRoles(t *testing.T) {
	var scratch [48]byte
	var f ragel.HeaderLine
	trusted := 0
	for index, name := range requestHeaderKeys[1:] {
		want, canonical := classifyTrustHeader(name)
		legacy := isLegacyScannedTrustHeader(string(name))
		if want != httpplan.TrustHeaderNone {
			trusted++
		}
		for _, prefix := range []string{strings.ToUpper(string(name)), " " + string(name) + "\t", string(name) + "\r"} {
			block := []byte(prefix + ": \tblue\r\nNext: green\x00\n")
			line, _, low := httpplan.RequestHeaderPlan().Split(block, scratch[:], true, &f)
			if f.Valid && f.ID != 0 {
				if low != nil {
					t.Fatal("redundant name copy")
				}
				low = []byte(httpplan.RequestHeaderPlan().Name(f.ID))
			}
			if int(f.ID) != index+1 || f.Valid != (len(prefix) == len(name)) || f.HasNUL ||
				!bytes.Equal(low, name) || string(f.Value(line)) != "blue" || f.Role == 0 {
				t.Fatalf("field %q %+v", prefix, f)
			}
			if httpplan.TrustHeaderKind(f.Class&httpplan.HeaderTrustKindMask) != want || (f.Class&httpplan.HeaderLegacyScan != 0) != legacy ||
				want != httpplan.TrustHeaderNone && httpplan.RequestHeaderPlan().Name(f.ID) != canonical {
				t.Fatalf("field classes %q %+v", prefix, f)
			}
			for _, value := range []string{"plain", "text/plain,application/xml", "v;w", "a|b", "a=1", ""} {
				v := []byte(value)
				httpplan.RequestHeaderPlan().Split([]byte(prefix+": "+value+"\r\n"), scratch[:], true, &f)
				if got := headerParameterValue(&f, v); got != isNonTrivialHeaderBytes(name, v) {
					t.Fatalf("admission %q / %q got %v", prefix, value, got)
				}
			}
		}
	}
	if trusted != 36 {
		t.Fatalf("expected all original proxy and route declarations, got %d", trusted)
	}
	raw := []byte("Set-Cookie: theme=dark; Path=/\r\n\r\n")
	httpplan.RequestHeaderPlan().Split(raw, scratch[:], false, &f)
	if f.Role != httpplan.HeaderResponseOnly {
		t.Fatal("request role", f)
	}
	httpplan.ResponseHeaderPlan().Split(raw, scratch[:], false, &f)
	if f.Role != httpplan.HeaderSetCookie || f.Class != 0 {
		t.Fatal("response role", f)
	}
}

// Reference projections operate only in tests.
var (
	hostDelimiters            = headerDelimiters("'\"${}<>;/\\@")
	headerValueDelimiters     = headerDelimiters(httpplan.HeaderValueBytes)
	headerStatementDelimiters = headerDelimiters("<>'\"`${}();|\\%@")
	headerQuotedDelimiters    = headerDelimiters("<>'`${}()\\|%@")
	headerParameterDelimiters = headerDelimiters("<>'\"`${}();|\\=%@")
)

func TestHeaderWireOctets(t *testing.T) {
	var scratch [48]byte
	var f ragel.HeaderLine
	for _, name := range requestHeaderKeys[1:] {
		var wantMask uint16
		switch string(name) {
		case "host":
			wantMask = httpplan.MarkHost
		case "accept", "connection", "te", "accept-encoding", "cache-control", "pragma", "upgrade-insecure-requests", "dnt", "priority", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua-mobile", "sec-ch-ua-platform":
			wantMask = httpplan.MarkParameter
		case "x-signature", "x-hub-signature", "x-hub-signature-256", "x-stripe-signature", "x-webhook-token", "x-slack-signature":
			wantMask = httpplan.MarkStatement
		case "sec-fetch-mode", "sec-ch-ua":
			wantMask = httpplan.MarkQuoted
		case "accept-language", "content-encoding", "transfer-encoding", "x-envoy-original-path":
			wantMask = httpplan.MarkValue
		default:
			if k, _ := classifyTrustHeader(name); k != httpplan.TrustHeaderNone {
				wantMask = httpplan.MarkValue
			}
		}
		base := append(append([]byte(nil), name...), []byte(": a.b\r\nZ: '\x00\n")...)
		for i := 0; i < 256; i++ {
			base[len(name)+3] = byte(i)
			line, _, _ := httpplan.RequestHeaderPlan().Split(base, scratch[:], false, &f)
			v := f.Value(line)
			var tags uint16
			if hostDelimiters.Contains(v) {
				tags |= httpplan.MarkHost
			}
			if headerStatementDelimiters.Contains(v) {
				tags |= httpplan.MarkStatement
			}
			if headerQuotedDelimiters.Contains(v) {
				tags |= httpplan.MarkQuoted
			}
			if headerValueDelimiters.Contains(v) {
				tags |= httpplan.MarkValue
			}
			if headerParameterDelimiters.Contains(v) {
				tags |= httpplan.MarkParameter
			}
			if f.ValueMask != wantMask || f.ValueTags != tags&wantMask || f.HasNUL != (i == 0) || headerParameterValue(&f, v) != isNonTrivialHeaderBytes(name, v) {
				t.Fatalf("%q octet %d tags %x mask %x projection %+v", name, i, tags, f.ValueMask, f)
			}
		}
	}
}
