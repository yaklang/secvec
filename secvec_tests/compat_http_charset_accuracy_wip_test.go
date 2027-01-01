//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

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
