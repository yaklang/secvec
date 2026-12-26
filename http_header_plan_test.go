package secvec

import (
	"bytes"
	"strings"
	"testing"
)

func TestRequestHeaderPlan(t *testing.T) {
	var buf [48]byte
	for i, name := range requestHeaderKeys[1:] {
		// A prefix recognizer may replace case folding only at the exact
		// wire separator. A malformed key still needs the old validation.
		for _, key := range []string{string(name), strings.ToUpper(string(name)), string(name) + " ", " " + string(name), "\t" + string(name), string(name) + "-extra", string(name) + "\x00"} {
			line := []byte(key + ": sample: text")
			colon, raw, low, valid := headerNameBytes(line, &buf)
			id, n := requestHeaderPlan.Prefix(line)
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
	for _, name := range requestParameterKeys {
		key := []byte(name)
		if kind, _ := classifyTrustHeader(key); kind != trustHeaderNone {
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
		id, n := responseHeaderPlan.Prefix(line)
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
		f, _ := rawContentTypePlan.Matches(raw)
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
			field, tail := httpStartLines.AfterFirst(raw)
			if statusCodePrefix(field) != parseStatusCode(line) || !bytes.Equal(rest, tail) || (rest == nil) != (tail == nil) {
				t.Fatalf("status mismatch length %d", len(raw))
			}
		}
	}
}
