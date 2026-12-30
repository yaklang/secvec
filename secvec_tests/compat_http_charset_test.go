//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestBorrowDeclaredMIMECharset(t *testing.T) {
	// Longer than the compiler's temporary []byte conversion buffer.
	ct := "text/plain; note=" + strings.Repeat("a", 80) + "; charset=utf-8"
	body := []byte("plain")
	reader := plans.CharsetOptions{Transcode: secvec.TranscodeHTTPText, Limit: 1024}
	if n := testing.AllocsPerRun(100, func() {
		b, changed, issue := secvec.ProjectHTTPText(reader.Declared(body, ct))
		if changed || issue != 0 || len(b) != len(body) || &b[0] != &body[0] {
			t.Fatal("unexpected conversion")
		}
	}); n != 0 {
		t.Fatalf("ordinary MIME parsing allocated %g times", n)
	}
	p := plans.ParseMIMEParams([]byte(`text/plain; name=""; name=b; charset=gbk; charset=utf-8`))
	if !p.Malformed || p.Name == nil || len(p.Name) != 0 || string(p.Charset) != "gbk" {
		t.Fatal("first parameter must be retained even when empty")
	}
}

func TestDeclaredTextCharset(t *testing.T) {
	for _, v := range []struct {
		ct, src, want string
		limit         int
		issue         secvec.HTTPScanIssue
	}{
		{"gb18030", "\xb6\xe0\xd3\xef\xd1\xd4", "多语言", 9, 0},
		{"gb18030", "\x900\x810", "𐀀", 4, 0},
		{"gbk", "\xb6\xe0\xd3\xef\xd1\xd4", "多语言", 12, 0},
		{"gb18030", "\xb6\xe0\xd3\xef\xd1\xd4", "多", 5, secvec.HTTPBodyDecodeLimit},
		{"gb18030", "\x900\x81", "", 12, secvec.HTTPCharsetError},
		{"gb18030", "\xb6\xe0", "", 0, secvec.HTTPBodyDecodeLimit},
		{"shift_jis", "\x95\xb6\x8e\x9a\x97\xf1", "文字列", 12, 0},
		{"shift-jis", "\x95\xb6\x8e\x9a\x97\xf1", "文字", 7, secvec.HTTPBodyDecodeLimit},
		{"sjis", "\xb1\xb2", "ｱｲ", 6, 0},
		{`"shift_jis"`, "\x95\xb6", "文", 4, 0},
		{`"shift_jis"`, "\x95", "", 4, secvec.HTTPCharsetError},
		{"shift_jis; charset=utf-8", "abc", "", 4, secvec.HTTPCharsetError},
		{"shift_jis", "\xff\xfeA\x00", "", 8, secvec.HTTPCharsetError},
		{"utf-8; charset=gb18030", "abc", "", 8, secvec.HTTPCharsetError},
	} {
		body := []byte(v.src)
		ct := "text/plain; note=\"x;charset=gbk\"; charset = " + v.ct
		b, changed, issue := secvec.ProjectHTTPText(plans.CharsetOptions{Transcode: secvec.TranscodeHTTPText, Limit: v.limit, Screen: true}.Read(body, ct))
		if issue != v.issue || issue&secvec.HTTPCharsetError != 0 && (changed || !bytes.Equal(b, body)) ||
			issue&secvec.HTTPCharsetError == 0 && (!changed || string(b) != v.want || cap(b) != len(b)) {
			t.Fatalf("charset %s: got %q changed %v issues %#x", v.ct, b, changed, issue)
		}
		if string(body) != v.src {
			t.Fatal("input modified")
		}
	}
	for _, ct := range []string{`text/plain; note="charset=gb18030"`, "application/octet-stream; charset=gb18030", "text/plain; charset=gb18030-extra", "text/plain; charset=utf-8"} {
		b := []byte{0xb6, 0xe0}
		if d, c, e := secvec.ProjectHTTPText(plans.CharsetOptions{Transcode: secvec.TranscodeHTTPText, Limit: 256, Screen: true}.Read(b, ct)); c || e != 0 || !bytes.Equal(b, d) {
			t.Fatalf("inferred charset for %q", ct)
		}
	}
	if _, c, e := secvec.ProjectHTTPText(plans.CharsetOptions{Transcode: secvec.TranscodeHTTPText, Limit: 256, Screen: false}.Read([]byte{0xb6, 0xe0}, "text/plain; charset=gb18030")); c || e != 0 {
		t.Fatal("legacy changed")
	}
}

func TestScreenDeclaredTextCharset(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const sjis = "Content-Type: Text/Plain; Charset=Shift_JIS\r\n"
	body := []byte("\x95\xb6\x8e\x9a\x97\xf1")
	result := screenBody(t, cfg, w, sjis, body, 0)
	if result.Review || result.Alert || result.Regions.Stats.DecodedBytes != 9 || result.Regions.Stats.PayloadBytes != 9 {
		t.Fatal("plain text", result.Regions.Stats)
	}
	screenBody(t, cfg, w, sjis, body[:5], secvec.HTTPCharsetError)
	z := formPart("title", "\r\nContent-Type: text/plain; charset=GB18030", []byte("\xb6\xe0\xd3\xef\xd1\xd4"))
	valid := formPart("value", "\r\nContent-Type: text/plain; charset=Shift_JIS", body)
	r := screenBody(t, cfg, w, formHeader, formBody(z, valid), 0)
	// Each MIME Content-Type with parameters also enters its own lane.
	const partHeaders = len("text/plain; charset=GB18030") + len("text/plain; charset=Shift_JIS")
	if s := r.Regions.Stats; s.InputFields != 4 || s.PayloadBytes != 18+partHeaders || s.BatchedFields != 4 {
		t.Fatal("part charset", s)
	}
	bad := formPart("bad", "\r\nContent-Type: text/plain; charset=Shift_JIS", body[:5])
	screenBody(t, cfg, w, formHeader, formBody(valid, bad), secvec.HTTPCharsetError)
	cfg.MaxDecodeBytes = 5
	screenBody(t, cfg, w, sjis, body, secvec.HTTPBodyDecodeLimit)
}

// The implicit check uses the first +A and at most 4 KiB of body.
// A declared encoding is allowed to look beyond that sample.
func TestUTF7BodyPrefix(t *testing.T) {
	for _, c := range []struct {
		s, ct string
		want  bool
	}{
		{"plain text", "", false},
		{"+ABcd +ACde", "", false},
		{"++ACde", "", true},
		{strings.Repeat("x", 4091) + "+AHde", "", true},
		{strings.Repeat("x", 4092) + "+AHde", "", false},
		{strings.Repeat("x", 4096) + "+", "charset=utf-7", true},
	} {
		if got := plans.ShiftCandidate([]byte(c.s), c.ct); got != c.want {
			t.Fatalf("len=%d ct=%q got %v want %v", len(c.s), c.ct, got, c.want)
		}
	}
	body := bytes.Repeat([]byte("page text "), 100)
	if n := testing.AllocsPerRun(100, func() {
		if plans.ShiftCandidate(body, "application/json") {
			t.Fatal("unexpected UTF-7")
		}
	}); n != 0 {
		t.Fatalf("ordinary body allocated %g times", n)
	}
}
