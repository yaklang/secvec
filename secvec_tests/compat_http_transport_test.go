//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"io"
	"reflect"
	"testing"
	"unicode/utf16"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func screenBody(t *testing.T, cfg secvec.HTTPMultiConfig, w *secvec.HTTPRegionWorkspace, headers string, body []byte, want secvec.HTTPScanIssue) secvec.HTTPDetection {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("POST /check HTTP/1.1\r\n"+headers+"\r\n"), body...)
	r, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != want || r.Incomplete != (want != 0) || r.Regions.Stats.Incomplete != (want&^secvec.HTTPSelectionLimit != 0) ||
		r.Incomplete && (!r.Alert && !r.Review || r.Resolution != 0) || r.Alert && r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("header %q bytes=%d want=%x issues=%x alert=%t review=%t incomplete=%t err=%v", headers, len(body), want, r.Regions.CoverageIssues(), r.Alert, r.Review, r.Incomplete, err)
	}
	return r
}

func TestScreenFramingAndLimits(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, c := range []struct {
		h, body string
		want    secvec.HTTPScanIssue
	}{
		{"", "", 0},
		{"Content-Length: 0\r\n", "", 0},
		{"Content-Length:\r\n", "", secvec.HTTPBodyLengthMismatch},
		{"Content-Length: 99999999999999999999\r\n", "", secvec.HTTPBodyLengthMismatch},
		{"Content-Length: 3\r\nContent-Length: 3\r\n", "k=v", secvec.HTTPFramingConflict},
		{"Transfer-Encoding: chunked\r\nContent-Length: 3\r\n", "0\r\n\r\n", secvec.HTTPFramingConflict},
		{"Transfer-Encoding: unknown\r\n", "data", secvec.HTTPTransferCoding | secvec.HTTPUnsupportedCoding},
		{"Content-Encoding: br\r\n", "data", secvec.HTTPContentCoding | secvec.HTTPUnsupportedCoding},
		{"Content-Encoding: identity\r\n", "data", 0},
		{"Content-Encoding: identity\r\nContent-Encoding: identity\r\n", "data", secvec.HTTPContentCoding},
		{"Host: a.test\r\nHost: b.test\r\n", "", secvec.HTTPFramingConflict},
		{"Bad name: test\r\n", "", secvec.HTTPMalformedHeader},
		{"Content-Type: text/plain\r\nContent-Type: text/plain\r\n", "", secvec.HTTPFramingConflict},
		{"Content-Type: application/json\r\n", "{\"key\":\"val\"", secvec.HTTPJSONFraming},
		{"Content-Length: 3\r\n", "k=v", 0},
	} {
		screenBody(t, cfg, w, c.h, []byte(c.body), c.want)
	}
	r, err := f.ScreenInto([]byte("GET /a b HTTP/1.1\r\nHost: demo.test\r\n"), cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != secvec.HTTPAmbiguousTarget|secvec.HTTPMalformedHeader || !r.Incomplete {
		t.Fatal("incomplete request line or header", err, r.Regions.Stats)
	}
	cfg.Limits.MaxRegions = 1
	cfg.Limits.MaxBytes = 2
	screenBody(t, cfg, w, "", []byte("x=ab&y=c"), secvec.HTTPPayloadLimit|secvec.HTTPFieldLimit)
	cfg.MaxDecodeBytes = -1
	if _, err := f.ScreenInto([]byte("GET / HTTP/1.1\r\n\r\n"), cfg, nil, w); err == nil {
		t.Fatal("negative decode limit")
	}
}

func TestScreenStandardByteLimit(t *testing.T) {
	f, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = 2048, 2048
	if w.SetStandardByteLimit(-1) == nil || (*secvec.HTTPRegionWorkspace)(nil).SetStandardByteLimit(0) == nil ||
		w.SetStandardByteLimit(128) != nil {
		t.Fatal("invalid standard budget validation")
	}
	plain := bytes.Repeat([]byte("a"), 900)
	const text = "Content-Type: text/plain\r\n"
	r := screenBody(t, cfg, w, text, plain, 0)
	if r.Regions.Stats.PayloadBytes != len(plain) || len(r.Regions.Fields) != 1 ||
		r.Regions.Fields[0].Vector[secvec.DimHTTPParamComplete] != 1 {
		t.Fatal("bulk field borrowed a display prefix")
	}
	screenBody(t, cfg, w, text, bytes.Repeat([]byte("a"), 2048), 0)
	screenBody(t, cfg, w, text, bytes.Repeat([]byte("a"), 2049), secvec.HTTPPayloadLimit)
	screenBody(t, cfg, w, text+"Content-Length: 12\r\n", plain, secvec.HTTPBodyLengthMismatch|secvec.HTTPPayloadLimit)
	// Check both the output budget and worker reuse after a bulk request.
	screenBody(t, cfg, w, text+"Content-Encoding: gzip\r\n", gzipBytesHelper(t, plain), secvec.HTTPBodyDecodeLimit)
	json := append(append([]byte(`{"value":"`), plain...), '"', '}')
	screenBody(t, cfg, w, "Content-Type: application/json\r\n", json, secvec.HTTPPayloadLimit)
	screenBody(t, cfg, w, text, append([]byte("key="), plain...), secvec.HTTPPayloadLimit)
	a := formBody(formPart("file", "", plain), formPart("ref", "", []byte("a.oastify.com")))
	r = screenBody(t, cfg, w, formHeader, a, 0)
	if !r.Alert || r.Evidence.Index != 1 || r.Evidence.Kind != secvec.HTTPBehaviorCallback ||
		r.Regions.Stats.PayloadBytes != len(plain)+len("a.oastify.com") {
		t.Fatal("bulk upload lost sibling evidence", r.Evidence)
	}
	small := cfg
	small.MaxDecodeBytes = 192
	screenBody(t, small, w, text, plain, secvec.HTTPPayloadLimit)
	small = cfg
	small.Limits.MaxBytes = 192
	screenBody(t, small, w, text, plain, secvec.HTTPPayloadLimit)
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

func TestScreenRecordReserve(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	_, _, uniform := screenWorker(t)
	cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = 512, 512
	const json = "Content-Type: application/json\r\n"
	const form = "Content-Type: application/x-www-form-urlencoded\r\n"
	const text = "Content-Type: text/plain\r\n"
	record := secvec.HTTPByteBudget{StandardBytes: 64, RecordReserve: true}
	part := string(bytes.Repeat([]byte("v"), 48))
	body := []byte(`{"first":"` + part + `","second":"` + part + `","last":"example%2Etest"}`)
	encoded := []byte("first=" + part + "&second=" + part + "&last=example%2Etest")
	if w.SetStandardByteLimit(64) != nil {
		t.Fatal("setup")
	}
	screenBody(t, cfg, w, json, body, secvec.HTTPPayloadLimit)
	if w.SetByteBudget(record) != nil || w.SetByteBudget(secvec.HTTPByteBudget{RecordReserve: true}) == nil ||
		w.SetByteBudget(secvec.HTTPByteBudget{StandardBytes: -1}) == nil {
		t.Fatal("record budget validation")
	}
	// Growing the aggregate budget must not alter offsets, the late
	// decoded value, its ranking or the evidence available to the model.
	for _, tc := range []struct {
		header string
		b      []byte
	}{{json, body}, {form, encoded}, {text, body}, {text, encoded}, {text, []byte(part + part)}} {
		want := screenBody(t, cfg, uniform, tc.header, tc.b, 0)
		got := screenBody(t, cfg, w, tc.header, tc.b, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("aggregate reserve changed the full scan", tc.header)
		}
	}
	// An oversized field is reported, and does not consume the capacity
	// of a legal field on either side. The operator still sees a gap.
	for _, tc := range []struct {
		header string
		b      []byte
	}{
		{json, []byte(`{"left":"` + part + `","large":"` + part + part + `","right":"` + part + `"}`)},
		{form, []byte("left=" + part + "&large=" + part + "+" + part + "&right=" + part)},
	} {
		got := screenBody(t, cfg, w, tc.header, tc.b, secvec.HTTPPayloadLimit)
		s := got.Regions.Stats
		if s.OmittedFields != 1 || s.InputFields != 2 || s.PayloadBytes != len(part)*2 || len(got.Regions.Fields) != 2 ||
			got.Regions.Fields[1].Name != "right" {
			t.Fatal("oversized field displaced a sibling", tc.header, s)
		}
	}
	// The reserve never increases field count, permits a malformed
	// record, or funds an expansion stage or an incomplete frame.
	small := cfg
	small.Limits.MaxRegions = 2
	screenBody(t, small, w, form, encoded, secvec.HTTPFieldLimit)
	small = cfg
	small.Limits.MaxBytes = len(body) - 1
	screenBody(t, small, w, json, body, secvec.HTTPPayloadLimit)
	small = cfg
	small.MaxDecodeBytes = len(body) - 1
	screenBody(t, small, w, json, body, secvec.HTTPPayloadLimit)
	screenBody(t, cfg, w, json, body[:len(body)-1], secvec.HTTPJSONFraming)
	screenBody(t, cfg, w, json+"Content-Length: 42\r\n", body, secvec.HTTPBodyLengthMismatch|secvec.HTTPPayloadLimit)
	compressed := screenBody(t, cfg, w, text+"Content-Encoding: gzip\r\n", gzipBytesHelper(t, []byte(part+part)), secvec.HTTPBodyDecodeLimit)
	if compressed.Regions.Stats.PayloadBytes > record.StandardBytes {
		t.Fatal("transport borrowed the reserve")
	}
	// The old API restores its original policy on the same worker.
	if err := w.SetStandardByteLimit(64); err != nil {
		t.Fatal(err)
	}
	screenBody(t, cfg, w, form, encoded, secvec.HTTPPayloadLimit)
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
		if !got.Alert || got.Evidence.Kind != secvec.HTTPBehaviorCallback || got.Evidence.Index != 1 ||
			!reflect.DeepEqual(got, want) {
			t.Fatalf("size %d: evidence %+v vs %+v", len(part), got.Evidence, want.Evidence)
		}
	}
	// A previous large lane must not extend the standard structured limit.
	body := append(append([]byte(`{"item":"`), bytes.Repeat([]byte("v"), len(large))...), '"', '}')
	screenBody(t, cfg, w, "Content-Type: application/json\r\n", body, secvec.HTTPPayloadLimit)
}

func TestScreenChunkedCoverage(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.MaxDecodeBytes = 6
	const chunked = "Transfer-Encoding: Chunked\r\n"
	for _, c := range []struct {
		body string
		want secvec.HTTPScanIssue
	}{
		{"0\r\n\r\n", 0},
		{"2;key=val\r\nab\r\n4\r\ncdef\r\n0\r\n\r\n", 0},
		{"7\r\nabcdefg\r\n0\r\n\r\n", secvec.HTTPBodyDecodeLimit},
		{"6\r\nabcdef\r\n1\r\ng\r\n0\r\n\r\n", secvec.HTTPBodyDecodeLimit},
		{"", secvec.HTTPChunkFraming},
		{"0\r\n", secvec.HTTPChunkFraming},
		{"0\r\n\r\nmore", secvec.HTTPChunkFraming},
		{"3\r\nab", secvec.HTTPChunkFraming},
		{"6\r\nabcdef\r\n", secvec.HTTPChunkFraming},
		{"6\r\nabcdef0\r\n\r\n", secvec.HTTPChunkFraming},
		{"3\nabc\n0\n\n", secvec.HTTPChunkFraming},
		{"8000000000000000\r\n", secvec.HTTPChunkFraming},
		{"0\r\nContent-Length: 0\r\n\r\n", secvec.HTTPFramingConflict},
		{"0\r\ninvalid\r\n\r\n", secvec.HTTPMalformedHeader | secvec.HTTPFieldDecodeLimit},
	} {
		r := screenBody(t, cfg, w, chunked, []byte(c.body), c.want)
		if r.Regions.Stats.DecodedBytes > cfg.MaxDecodeBytes {
			t.Fatal("over budget")
		}
	}
	cfg.MaxDecodeBytes = 128
	r := screenBody(t, cfg, w, chunked, []byte("3\r\nk=v\r\n0\r\nX-Result: a.oastify.com\r\n\r\n"), 0)
	if !r.Alert || r.Evidence.Location != secvec.LocHeader || r.Evidence.Kind != secvec.HTTPBehaviorCallback {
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
		want := secvec.HTTPScanIssue(0)
		if n > cfg.MaxDecodeBytes {
			want = secvec.HTTPBodyDecodeLimit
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
				screenBody(t, cfg, w, "Content-Encoding: deflate\r\n", append(b.Bytes(), 0xff), secvec.HTTPContentCoding)
			}
		}
	}
	gz := gzipBytesHelper(t, exact)
	screenBody(t, cfg, w, coding, gz[:len(gz)-1], secvec.HTTPContentCoding)
	gz[len(gz)-5] ^= 1
	screenBody(t, cfg, w, coding, gz, secvec.HTTPContentCoding)
	screenBody(t, cfg, w, coding, nil, secvec.HTTPContentCoding)
	screenBody(t, cfg, w, coding, []byte{1}, secvec.HTTPContentCoding)
	both := append(gzipBytesHelper(t, []byte("key=alpha")), gzipBytesHelper(t, []byte("&part=x.oastify.com"))...)
	r := screenBody(t, cfg, w, coding, both, 0)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || r.Evidence.Location != secvec.LocBody {
		t.Fatal("second member", r.Evidence)
	}
	raw := []byte("{\"id\":1}")
	screenBody(t, cfg, w, coding, raw, secvec.HTTPContentCoding)
	cfg.ContentDecoded = true
	screenBody(t, cfg, w, coding, raw, 0)
	cfg.ContentDecoded = false
	screenBody(t, cfg, w, coding, raw, secvec.HTTPContentCoding)
	old, err := f.FilterInto(append([]byte("POST / HTTP/1.1\r\n"+coding+"\r\n"), raw...), cfg, nil, w)
	if err != nil || old.Incomplete {
		t.Fatal("screen state leaked", err)
	}
}

func TestScreenCharsetLimits(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.MaxDecodeBytes = 4
	const u16 = "Content-Type: text/plain; charset=utf-16le\r\n"
	screenBody(t, cfg, w, u16, []byte{'x'}, secvec.HTTPCharsetError)
	screenBody(t, cfg, w, u16, []byte{0, 0xd8}, secvec.HTTPCharsetError)
	for _, tc := range []struct {
		text string
		want secvec.HTTPScanIssue
	}{
		{"a中", 0}, {"😀", 0}, {"😀a", secvec.HTTPBodyDecodeLimit}, {"中中", secvec.HTTPBodyDecodeLimit},
	} {
		var data []byte
		for _, u := range utf16.Encode([]rune(tc.text)) {
			data = binary.LittleEndian.AppendUint16(data, u)
		}
		screenBody(t, cfg, w, u16, data, tc.want)
	}
	const u7 = "Content-Type: text/plain; charset=utf-7\r\n"
	screenBody(t, cfg, w, u7, []byte("a+ADw-"), 0)
	screenBody(t, cfg, w, u7, []byte("a+-b+-c"), secvec.HTTPBodyDecodeLimit)
	screenBody(t, cfg, w, u7, []byte("x+?"), secvec.HTTPCharsetError)
}

func TestIncompleteSiblingKeepsFieldDecision(t *testing.T) {
	_, cfg, w := screenWorker(t)
	for _, bad := range []string{"", "Bad name: yes\r\n"} {
		var issue secvec.HTTPScanIssue
		if bad != "" {
			issue = secvec.HTTPMalformedHeader
		}
		r := screenBody(t, cfg, w, "X-Test: phpinfo()\r\n"+bad, nil, issue)
		if r.BaseAlert || !r.Alert || r.ScoredValues != 1 || r.Evidence.Kind != 0 {
			t.Fatal("complete field was not independently evaluated", r.BaseAlert, r.Alert, r.ScoredValues)
		}
	}
	cfg.Selection.MinK, cfg.Selection.MaxK, cfg.Selection.ExpandAt = 1, 1, 0
	r := screenBody(t, cfg, w, "", []byte("a=123&b=456"), secvec.HTTPSelectionLimit)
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
		r := secvec.ObserveHTTPChunks(b, n, 64)
		dec, ok := r.Prefix, r.Available
		if len(dec) > n || r.Stats.Incomplete != (r.Stats.Issues != 0) || !ok && !r.Stats.Incomplete {
			t.Fatal("chunk decode budget or status")
		}
		for _, ct := range []string{"utf-7", "utf-16le", "utf-16be"} {
			d, changed, _ := secvec.ProjectHTTPText(plans.CharsetOptions{Transcode: secvec.TranscodeHTTPText, Limit: n}.Read(b, ct))
			if changed && len(d) > n {
				t.Fatal("charset decode budget")
			}
		}
	})
}
