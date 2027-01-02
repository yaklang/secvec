//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestTerminalBodyEvidence(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const headers = "Host: collector.test\r\nSec-Fetch-Mode: no-cors\r\nUser-Agent: Browser\r\nOrigin: https://reader.test\r\n"
	const ping = "Ping-To: https://reader.test/article\r\nContent-Type: text/ping\r\n"
	const marker = "PING\x00"
	run := func(body, h, target string) secvec.HTTPFilterResult {
		t.Helper()
		raw := "POST /record" + target + " HTTP/1.1\r\n" + h + "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		r, err := f.ScreenInto([]byte(raw), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range []struct{ body, h string }{{"x\x00", headers}, {marker, headers + ping}} {
		r := run(c.body, c.h, "")
		if r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedMetadata || !r.BaseAlert {
			t.Errorf("length=%d base=%t alert=%t review=%t incomplete=%t resolution=%d", len(c.body), r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution)
		}
		found := false
		for _, v := range r.Regions.Fields {
			if v.Location == secvec.LocBody && v.Vector[secvec.Dim2xEvasionPackerObfusc] > 0 && v.Vector[secvec.DimHTTPParamComplete] == 1 {
				found = true
			}
		}
		if !found {
			t.Error("missing original body evidence")
		}
	}
	for j, c := range []struct{ body, h string }{
		{"\x00x", headers}, {"x\x00y", headers}, {"x\x00\x00", headers}, {" \x00", headers}, {"\x80\x00", headers},
		{"y\x00", headers + "Content-Type: application/octet-stream\r\n"},
		{marker, headers}, {marker, headers + "Content-Type: text/ping\r\n"},
		{"ABCD\x00", headers + ping}, {"PIN\x00G", headers + ping},
		{marker, headers + ping + "Content-Encoding: identity\r\n"},
		{marker, headers + ping + "Sec-Fetch-Mode: no-cors\r\n"},
		{marker, headers + ping + "Origin: https://reader.test\r\n"},
		{marker, headers + ping + "Ping-To: https://elsewhere.test/\r\n"},
		{marker, headers + ping + "User-Agent: Browser\r\n"},
		{marker, strings.ReplaceAll(headers+ping, "no-cors", "navigate")},
		{"x\x00", strings.ReplaceAll(headers, "no-cors", "invalid")},
		{"x\x00", headers + "Ping-To: https://reader.test/\r\n"},
		{marker, strings.ReplaceAll(headers+ping, "Origin:", "X-Unrelated:")},
		{marker, headers + ping + "Content-Length: 5\r\n"},
		{marker, headers + ping + "X-Extra: data\x00\r\n"},
	} {
		r := run(c.body, c.h, "")
		if r.Resolution != 0 {
			t.Errorf("collision %d incorrectly resolved (%d)", j, r.Resolution)
		}
	}
	for _, target := range []string{"?other=%00", "?v=%3bhostname%3b"} {
		if r := run(marker, headers+ping, target); !r.Alert || r.Resolution != 0 {
			t.Errorf("independent field lost alert=%t resolution=%d", r.Alert, r.Resolution)
		}
	}
	cfg.MaxDecodeBytes = 3
	r := run(marker, headers+ping, "")
	if !r.Incomplete || r.Resolution != 0 || (!r.Alert && !r.Review) {
		t.Fatalf("lost incomplete state: %+v", r.Regions.Stats)
	}
}
