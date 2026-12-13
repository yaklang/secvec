//go:build minirehs_regions

package secvec

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"io"
	"reflect"
	"testing"
	"unicode/utf16"
)

func screenBody(t *testing.T, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, headers string, body []byte, want HTTPScanIssue) HTTPDetection {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("POST /check HTTP/1.1\r\n"+headers+"\r\n"), body...)
	r, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != want || r.Incomplete != (want != 0) || r.Regions.Stats.Incomplete != (want&^HTTPSelectionLimit != 0) ||
		r.Incomplete && (!r.Alert && !r.Review || r.Resolution != 0) || r.Alert && r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("header %q bytes=%d want=%x issues=%x alert=%t review=%t incomplete=%t err=%v", headers, len(body), want, r.Regions.CoverageIssues(), r.Alert, r.Review, r.Incomplete, err)
	}
	return r
}

func TestScreenFramingAndLimits(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, c := range []struct {
		h, body string
		want    HTTPScanIssue
	}{
		{"", "", 0},
		{"Content-Length: 0\r\n", "", 0},
		{"Content-Length:\r\n", "", HTTPBodyLengthMismatch},
		{"Content-Length: 99999999999999999999\r\n", "", HTTPBodyLengthMismatch},
		{"Content-Length: 3\r\nContent-Length: 3\r\n", "k=v", HTTPFramingConflict},
		{"Transfer-Encoding: chunked\r\nContent-Length: 3\r\n", "0\r\n\r\n", HTTPFramingConflict},
		{"Transfer-Encoding: unknown\r\n", "data", HTTPTransferCoding | HTTPUnsupportedCoding},
		{"Content-Encoding: br\r\n", "data", HTTPContentCoding | HTTPUnsupportedCoding},
		{"Content-Encoding: identity\r\n", "data", 0},
		{"Content-Encoding: identity\r\nContent-Encoding: identity\r\n", "data", HTTPContentCoding},
		{"Host: a.test\r\nHost: b.test\r\n", "", HTTPFramingConflict},
		{"Bad name: test\r\n", "", HTTPMalformedHeader},
		{"Content-Type: text/plain\r\nContent-Type: text/plain\r\n", "", HTTPFramingConflict},
		{"Content-Type: application/json\r\n", "{\"key\":\"val\"", HTTPJSONFraming},
		{"Content-Length: 3\r\n", "k=v", 0},
	} {
		screenBody(t, cfg, w, c.h, []byte(c.body), c.want)
	}
	r, err := f.ScreenInto([]byte("GET /a b HTTP/1.1\r\nHost: demo.test\r\n"), cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != HTTPAmbiguousTarget|HTTPMalformedHeader || !r.Incomplete {
		t.Fatal("incomplete request line or header", err, r.Regions.Stats)
	}
	cfg.Limits.MaxRegions = 1
	cfg.Limits.MaxBytes = 2
	screenBody(t, cfg, w, "", []byte("x=ab&y=c"), HTTPPayloadLimit|HTTPFieldLimit)
	cfg.MaxDecodeBytes = -1
	if _, err := f.ScreenInto([]byte("GET / HTTP/1.1\r\n\r\n"), cfg, nil, w); err == nil {
		t.Fatal("negative decode limit")
	}
}

func TestScreenStandardByteLimit(t *testing.T) {
	f, cfg, w := screenWorker(t)
	cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = 2048, 2048
	if w.SetStandardByteLimit(-1) == nil || (*HTTPRegionWorkspace)(nil).SetStandardByteLimit(0) == nil ||
		w.SetStandardByteLimit(128) != nil {
		t.Fatal("invalid standard budget validation")
	}
	plain := bytes.Repeat([]byte("a"), 900)
	const text = "Content-Type: text/plain\r\n"
	r := screenBody(t, cfg, w, text, plain, 0)
	if r.Regions.Stats.PayloadBytes != len(plain) || len(r.Regions.Fields) != 1 ||
		r.Regions.Fields[0].Vector[DimHTTPParamComplete] != 1 {
		t.Fatal("bulk field borrowed a display prefix")
	}
	screenBody(t, cfg, w, text, bytes.Repeat([]byte("a"), 2048), 0)
	screenBody(t, cfg, w, text, bytes.Repeat([]byte("a"), 2049), HTTPPayloadLimit)
	screenBody(t, cfg, w, text+"Content-Length: 12\r\n", plain, HTTPBodyLengthMismatch|HTTPPayloadLimit)
	// Check both the output budget and worker reuse after a bulk request.
	screenBody(t, cfg, w, text+"Content-Encoding: gzip\r\n", gzipBytesHelper(t, plain), HTTPBodyDecodeLimit)
	json := append(append([]byte(`{"value":"`), plain...), '"', '}')
	screenBody(t, cfg, w, "Content-Type: application/json\r\n", json, HTTPPayloadLimit)
	screenBody(t, cfg, w, text, append([]byte("key="), plain...), HTTPPayloadLimit)
	a := formBody(formPart("file", "", plain), formPart("ref", "", []byte("a.oastify.com")))
	r = screenBody(t, cfg, w, formHeader, a, 0)
	if !r.Alert || r.Evidence.Index != 1 || r.Evidence.Kind != HTTPBehaviorCallback ||
		r.Regions.Stats.PayloadBytes != len(plain)+len("a.oastify.com") {
		t.Fatal("bulk upload lost sibling evidence", r.Evidence)
	}
	small := cfg
	small.MaxDecodeBytes = 192
	screenBody(t, small, w, text, plain, HTTPPayloadLimit)
	small = cfg
	small.Limits.MaxBytes = 192
	screenBody(t, small, w, text, plain, HTTPPayloadLimit)
	// The extraction-only interface retains its configured limits.
	req := append([]byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"), json...)
	if r, err := f.FilterInto(req, cfg, nil, w); err != nil || r.Incomplete {
		t.Fatal("bulk option leaked into FilterInto", err)
	}
	if err := w.SetStandardByteLimit(0); err != nil {
		t.Fatal(err)
	}
	screenBody(t, cfg, w, "Content-Type: application/json\r\n", json, 0)
}

func TestScreenLargeOffsetReuse(t *testing.T) {
	_, cfg, w := screenWorker(t)
	_, _, uniform := screenWorker(t)
	cfg.MaxDecodeBytes, cfg.Limits.MaxBytes = 1<<20, 1<<20
	if err := w.SetStandardByteLimit(128 << 10); err != nil {
		t.Fatal(err)
	}
	// A late decode in a large multipart part must agree with the uniform
	// budget on all vectors, decisions and the separate evidence field.
	large := append(bytes.Repeat([]byte("row serial\n"), 16000), []byte("%2520end")...)
	ref := formPart("ref", "", []byte("check%252eoastify%252ecom"))
	for _, part := range [][]byte{large, []byte("short%20row"), large} {
		body := formBody(formPart("file", "", part), ref)
		want := screenBody(t, cfg, uniform, formHeader, body, 0)
		got := screenBody(t, cfg, w, formHeader, body, 0)
		if !got.Alert || got.Evidence.Kind != HTTPBehaviorCallback || got.Evidence.Index != 1 ||
			!reflect.DeepEqual(got, want) {
			t.Fatalf("size %d: evidence %+v vs %+v", len(part), got.Evidence, want.Evidence)
		}
	}
	// A previous large lane must not extend the standard structured limit.
	body := append(append([]byte(`{"item":"`), bytes.Repeat([]byte("v"), len(large))...), '"', '}')
	screenBody(t, cfg, w, "Content-Type: application/json\r\n", body, HTTPPayloadLimit)
}

func TestScreenChunkedCoverage(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.MaxDecodeBytes = 6
	const chunked = "Transfer-Encoding: Chunked\r\n"
	for _, c := range []struct {
		body string
		want HTTPScanIssue
	}{
		{"0\r\n\r\n", 0},
		{"2;key=val\r\nab\r\n4\r\ncdef\r\n0\r\n\r\n", 0},
		{"7\r\nabcdefg\r\n0\r\n\r\n", HTTPBodyDecodeLimit},
		{"6\r\nabcdef\r\n1\r\ng\r\n0\r\n\r\n", HTTPBodyDecodeLimit},
		{"", HTTPChunkFraming},
		{"0\r\n", HTTPChunkFraming},
		{"0\r\n\r\nmore", HTTPChunkFraming},
		{"3\r\nab", HTTPChunkFraming},
		{"6\r\nabcdef\r\n", HTTPChunkFraming},
		{"6\r\nabcdef0\r\n\r\n", HTTPChunkFraming},
		{"3\nabc\n0\n\n", HTTPChunkFraming},
		{"8000000000000000\r\n", HTTPChunkFraming},
		{"0\r\nContent-Length: 0\r\n\r\n", HTTPFramingConflict},
		{"0\r\ninvalid\r\n\r\n", HTTPMalformedHeader | HTTPFieldDecodeLimit},
	} {
		r := screenBody(t, cfg, w, chunked, []byte(c.body), c.want)
		if r.Regions.Stats.DecodedBytes > cfg.MaxDecodeBytes {
			t.Fatal("over budget")
		}
	}
	cfg.MaxDecodeBytes = 128
	r := screenBody(t, cfg, w, chunked, []byte("3\r\nk=v\r\n0\r\nX-Result: a.oastify.com\r\n\r\n"), 0)
	if !r.Alert || r.Evidence.Location != LocHeader || r.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatal("lost trailer evidence", r.Evidence)
	}
}

func TestScreenContentCoding(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const coding = "Content-Encoding: gzip\r\n"
	cfg.MaxDecodeBytes = 64
	exact := bytes.Repeat([]byte("x"), cfg.MaxDecodeBytes)
	for _, n := range []int{0, 1, 63, 64, 65, 4096} {
		input := bytes.Repeat([]byte("a"), n)
		want := HTTPScanIssue(0)
		if n > cfg.MaxDecodeBytes {
			want = HTTPBodyDecodeLimit
		}
		gz := gzipBytesHelper(t, input)
		r := screenBody(t, cfg, w, coding, gz, want)
		if r.Regions.Stats.DecodedBytes != min(n, cfg.MaxDecodeBytes) {
			t.Fatal("gzip size", n, r.Regions.Stats.DecodedBytes)
		}
		for _, wrapper := range []bool{true, false} {
			var b bytes.Buffer
			var out io.WriteCloser
			if wrapper {
				out = zlib.NewWriter(&b)
			} else {
				var err error
				out, err = flate.NewWriter(&b, flate.DefaultCompression)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := out.Write(input); err != nil {
				t.Fatal(err)
			}
			if err := out.Close(); err != nil {
				t.Fatal(err)
			}
			screenBody(t, cfg, w, "Content-Encoding: deflate\r\n", b.Bytes(), want)
			if n <= 64 {
				screenBody(t, cfg, w, "Content-Encoding: deflate\r\n", append(b.Bytes(), 0xff), HTTPContentCoding)
			}
		}
	}
	gz := gzipBytesHelper(t, exact)
	screenBody(t, cfg, w, coding, gz[:len(gz)-1], HTTPContentCoding)
	gz[len(gz)-5] ^= 1
	screenBody(t, cfg, w, coding, gz, HTTPContentCoding)
	screenBody(t, cfg, w, coding, nil, HTTPContentCoding)
	screenBody(t, cfg, w, coding, []byte{1}, HTTPContentCoding)
	both := append(gzipBytesHelper(t, []byte("key=alpha")), gzipBytesHelper(t, []byte("&part=x.oastify.com"))...)
	r := screenBody(t, cfg, w, coding, both, 0)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || r.Evidence.Location != LocBody {
		t.Fatal("second member", r.Evidence)
	}
	raw := []byte("{\"id\":1}")
	screenBody(t, cfg, w, coding, raw, HTTPContentCoding)
	cfg.ContentDecoded = true
	screenBody(t, cfg, w, coding, raw, 0)
	cfg.ContentDecoded = false
	screenBody(t, cfg, w, coding, raw, HTTPContentCoding)
	old, err := f.FilterInto(append([]byte("POST / HTTP/1.1\r\n"+coding+"\r\n"), raw...), cfg, nil, w)
	if err != nil || old.Incomplete {
		t.Fatal("screen state leaked", err)
	}
}

func TestScreenCharsetLimits(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.MaxDecodeBytes = 4
	const u16 = "Content-Type: text/plain; charset=utf-16le\r\n"
	screenBody(t, cfg, w, u16, []byte{'x'}, HTTPCharsetError)
	screenBody(t, cfg, w, u16, []byte{0, 0xd8}, HTTPCharsetError)
	for _, tc := range []struct {
		text string
		want HTTPScanIssue
	}{
		{"a中", 0}, {"😀", 0}, {"😀a", HTTPBodyDecodeLimit}, {"中中", HTTPBodyDecodeLimit},
	} {
		var data []byte
		for _, u := range utf16.Encode([]rune(tc.text)) {
			data = binary.LittleEndian.AppendUint16(data, u)
		}
		screenBody(t, cfg, w, u16, data, tc.want)
	}
	const u7 = "Content-Type: text/plain; charset=utf-7\r\n"
	screenBody(t, cfg, w, u7, []byte("a+ADw-"), 0)
	screenBody(t, cfg, w, u7, []byte("a+-b+-c"), HTTPBodyDecodeLimit)
	screenBody(t, cfg, w, u7, []byte("x+?"), HTTPCharsetError)
}

func TestIncompleteSiblingKeepsFieldDecision(t *testing.T) {
	_, cfg, w := screenWorker(t)
	for _, bad := range []string{"", "Bad name: yes\r\n"} {
		var issue HTTPScanIssue
		if bad != "" {
			issue = HTTPMalformedHeader
		}
		r := screenBody(t, cfg, w, "X-Test: phpinfo()\r\n"+bad, nil, issue)
		if r.BaseAlert || !r.Alert || r.ScoredValues != 1 || r.Evidence.Kind != 0 {
			t.Fatal("complete field was not independently evaluated", r.BaseAlert, r.Alert, r.ScoredValues)
		}
	}
	cfg.Selection.MinK, cfg.Selection.MaxK, cfg.Selection.ExpandAt = 1, 1, 0
	r := screenBody(t, cfg, w, "", []byte("a=123&b=456"), HTTPSelectionLimit)
	if !r.Review || r.Regions.Stats.Incomplete {
		t.Fatal("selection confused with framing")
	}
}

func FuzzHTTPTransportCoverage(f *testing.F) {
	for _, seed := range []string{"0\r\n\r\n", "2;ok\r\nAB\r\n0\r\nX-Key: blue\r\n\r\n", "zz", "7fffffffffffffff\r\n", "abc\r\n"} {
		f.Add([]byte(seed), uint16(4))
	}
	f.Fuzz(func(t *testing.T, b []byte, budget uint16) {
		n := 1 + int(budget)
		opts := httpRegionBudget{screen: true, maxFields: 64, maxBytes: n, decodeBytes: n}
		pb := httpParamBatch{regions: &opts}
		pb.init()
		dec, _, ok := readHTTPChunks(b, n, &pb)
		if len(dec) > n || pb.stats.Incomplete != (pb.stats.Issues != 0) || !ok && !pb.stats.Incomplete {
			t.Fatal("chunk decode budget or status")
		}
		for _, ct := range []string{"utf-7", "utf-16le", "utf-16be"} {
			d, changed, _ := normalizeBodyCharsetEvasion(b, ct, n)
			if changed && len(d) > n {
				t.Fatal("charset decode budget")
			}
		}
	})
}
