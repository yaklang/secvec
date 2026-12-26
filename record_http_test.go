package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRecordHTTPFileKinds(t *testing.T) {
	const host = "Host: docs.example.test\r\n"
	const post = "POST /notes HTTP/1.1\r\n" + host
	const response = "HTTP/1.1 200 OK\r\n"
	for _, tc := range []struct{ name, message, kind string }{
		{"origin", "GET /news HTTP/1.1\r\n" + host + "\r\n", "request"},
		{"short origin", "GET / HTTP/1.1\r\n" + host + "\r\n", ""},
		{"head", "HEAD / HTTP/1.1\r\n" + host + "\r\n", "request"},
		{"folded file id", "HEAD / HTTP/1.1\r\n" + host + "X-Request-ID: card\r\n monday\r\n\r\n", "request"},
		{"text", post + "Content-Length: 5\r\nContent-Type: TEXT/PLAIN; charset=UTF-8\r\n\r\nHello", "request"},
		{"form", post + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nday=May", "request"},
		{"chunked", post + "Transfer-Encoding: chunked\r\n\r\n3\r\nMay\r\n0\r\n\r\n", "request"},
		{"redirect", "HTTP/1.1 302 Found\r\nLocation: https://docs.example.test/notes\r\n\r\n", "redirect"},
		{"empty", "HTTP/1.1 204 No Content\r\nCache-Control: no-cache\r\n\r\n", "response"},
		{"status", response + "Content-Type: text/html\r\n\r\n<h1>Ready</h1>", "html_response"},
		{"text response", response + "Content-Type: text/plain\r\n\r\nTuesday", "response"},
		{"json", response + "Content-Type: application/json; charset=gb18030\r\n\r\n{\"date\":\"May\"}", "response"},
		{"other reason", "HTTP/1.1 200 Success\r\nContent-Type: text/plain\r\n\r\nTuesday", ""},
		{"loose line endings", "GET /news HTTP/1.1\nHost: docs.example.test\n\n", ""},
		{"padded type", response + "Content-Type: text/plain \r\n\r\nFriday", ""},
		{"unfinished", response + "Content-Type: text/plain\r\n", ""},
	} {
		if got := plainHTTPMessageKind([]byte(tc.message)); got != tc.kind {
			t.Errorf("%s got %q want %q", tc.name, got, tc.kind)
		}
	}
}

func TestRecordHTTPFileChunkFraming(t *testing.T) {
	const raw = "3\r\nMay\r\n2\r\n 1\r\n0\r\n\r\n"
	var tmp [1024]byte
	got, ok := decodePlainChunkedBody([]byte(raw), tmp[:0])
	if !ok || string(got) != "May 1" {
		t.Fatalf("%q %v", got, ok)
	}
	for i := 0; i < len(raw); i++ {
		if _, ok := decodePlainChunkedBody([]byte(raw[:i]), tmp[:0]); ok {
			t.Errorf("accepted truncated record at %d", i)
		}
	}
	for _, v := range []struct {
		s  string
		ok bool
	}{
		{"0\r\n\r\n", true}, {"0000\r\n\r\n", true}, {"00000\r\n\r\n", false},
		{strings.ReplaceAll(raw, "\r\n", "\n"), false},
		{"200\r\n" + strings.Repeat("m", 512) + "\r\n0\r\n\r\n", true},
		{"201\r\n" + strings.Repeat("m", 513) + "\r\n0\r\n\r\n", false},
	} {
		if _, ok := decodePlainChunkedBody([]byte(v.s), tmp[:0]); ok != v.ok {
			t.Errorf("length %d accepted=%t", len(v.s), ok)
		}
	}
}

func TestRecordHTTPFileMultipart(t *testing.T) {
	const header = "POST /notes HTTP/1.1\r\nHost: docs.example.test\r\nContent-Type: multipart/form-data; boundary=may\r\n\r\n"
	const part = "--may\r\nContent-Disposition: form-data; name=\"memo\"; filename=\"dates.txt\"\r\nContent-Type: text/plain\r\n\r\nMay calendar\r\n--may--\r\n"
	for _, tc := range []struct{ name, body, want string }{
		{"canonical", part, "request"},
		{"case insensitive part type", strings.Replace(part, "text/plain", "Text/Plain", 1), "request"},
		{"different file type", strings.Replace(part, "dates.txt", "dates.csv", 1), ""},
		{"preamble", "notes\r\n" + part, ""},
		{"unfinished", strings.TrimSuffix(part, "\r\n"), ""},
		{"other closing layout", strings.Replace(part, "--may--\r\n", "--may--\n", 1), ""},
		{"padded boundary", strings.Replace(part, "--may\r\n", "--may \n", 1), ""},
	} {
		if got := plainHTTPMessageKind([]byte(header + tc.body)); got != tc.want {
			t.Errorf("%s got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestRecordHTTPCaptureProjection(t *testing.T) {
	const src = "GET https://docs.example.test/notes?day=May HTTP/1.1\nHost: docs.example.test\nForwarded: host=docs.example.test; proto=https\nAccept: text/plain\n\n"
	var fields [8]ragel.RecordHTTPLine
	f := capturedRecordPlan.Read([]byte(src), false, fields[:], nil)
	h := fields[1]
	if !f.HasStart || !f.BareBreak || f.Lines != 3 || src[f.AuthorityStart:f.AuthorityEnd] != "docs.example.test" ||
		src[h.TokenStart:h.TokenEnd] != "docs.example.test" || h.Role != recordForwarded {
		t.Fatalf("%+v %+v", f, h)
	}
	for _, s := range []string{src, strings.ReplaceAll(src, "\n", "\r\n"), "Note: morning\nDate: May", "Host: docs.example.test\r\nAccept: */*"} {
		for _, deferProof := range []bool{false, true} {
			if got := embeddedHTTPProtocolOrHeaderProofMode([]byte(s), deferProof); got.family != "" {
				t.Errorf("ordinary record %q: %+v", s, got)
			}
		}
	}
}
