//go:build minirehs_regions

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

func TestShadowAccounting(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	data := []row{
		{Request: []byte("GET / HTTP/1.1\r\nHost: shop.invalid\r\n\r\n"), Label: "benign"},
		{Request: []byte("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n"), Label: "benign"},
	}
	var out bytes.Buffer
	if err = measure(data, 1, cfg, &out, options{shadow: true}); err != nil {
		t.Fatal(err)
	}
	var r report
	if err = json.Unmarshal(out.Bytes(), &r); err != nil || !r.Settings.Shadow || r.ShadowActions[secvec.HTTPAllow] != 1 ||
		r.ShadowActions[secvec.HTTPReview] != 1 || r.Incomplete != 1 || len(r.ShadowActions) != 2 {
		t.Fatal(err, r.ShadowActions, r.Incomplete)
	}
}

func TestReportUnits(t *testing.T) {
	r := report{InputBytes: 5_000_000, CompleteBytes: 3_000_000, PayloadBytes: 2_000_000, Incomplete: 400}
	times := make([]int64, 1000)
	for i := range times {
		times[i] = int64(1000 - i)
	}
	r.finish(times, 2*time.Second)
	if r.QPS != 500 || r.CompleteQPS != 300 || r.PayloadMbit != 8 || r.InputMBs != 2.5 || r.InputMbit != 20 || r.CompleteMbit != 12 ||
		r.P50 != 500 || r.P95 != 950 || r.P99 != 990 || r.P999 != 999 {
		t.Fatal(r)
	}
	r.Incomplete = 0
	r.finish([]int64{77}, time.Second)
	if r.P50 != 77 || r.P999 != 77 {
		t.Fatal(r)
	}
}

func TestReportFraming(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	raw := "POST / HTTP/1.1\r\nX-Label: one\r\n\ttwo\r\nContent-Length: 8\r\nContent-Type: application/json\r\n\r\ne31bXXt9"
	buf := binary.BigEndian.AppendUint32(nil, 1)
	buf = binary.BigEndian.AppendUint32(append(buf, 0), uint32(len(raw)))
	buf = append(buf, raw...)
	var out bytes.Buffer
	o := options{framing: secvec.HTTPFramingOptions{WireMessage: true, UnfoldHeaders: true, JSONContainers: true, Base64JSON: true, JSONSingleQuotes: true, JSONBareKeys: true}}
	if err := benchmark(bytes.NewReader(buf), &out, cfg, "framed", 1024, 1024, 1, "", o); err != nil {
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || !r.Settings.WireMessage || !r.Settings.UnfoldHeaders || r.ProtocolAnomalies != 1 || r.Incomplete != 0 || r.UnfoldedHeaders != 1 || r.UnfoldedBytes != 10 {
		t.Fatal("framing not reported", err)
	}
	if !r.Settings.JSONContainers || r.JSONRecordBreaks != 2 || !r.Settings.Base64JSON || r.Base64JSONBytes != 8 {
		t.Fatal("missing record stream")
	}
	if !r.Settings.JSONSingleQuotes || !r.Settings.JSONBareKeys || r.JSONSingleQuoted != 0 || r.JSONBareKeys != 0 {
		t.Fatal("JSON configuration confused with observed syntax")
	}
}

func TestReportRecordReserve(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = 512, 512
	part := strings.Repeat("a", 48)
	raw := "POST /items HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=" + part + "&b=" + part
	buf := binary.BigEndian.AppendUint32(nil, 1)
	buf = binary.BigEndian.AppendUint32(append(buf, 0), uint32(len(raw)))
	buf = append(buf, raw...)
	for _, enabled := range []bool{false, true} {
		var out bytes.Buffer
		o := options{budget: secvec.HTTPByteBudget{StandardBytes: 64, RecordReserve: enabled}}
		if err := benchmark(bytes.NewReader(buf), &out, cfg, "framed", 1024, 1024, 1, "", o); err != nil {
			t.Fatal(err)
		}
		var r report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Settings.RecordReserve != enabled || r.Settings.StandardBytes != 64 ||
			(r.Incomplete == 0) != enabled || (r.CompletePayloadBytes == 96) != enabled {
			t.Fatal("incorrect budget or coverage", err, r.Settings, r.Incomplete, r.CompletePayloadBytes)
		}
	}
}

func TestCPUProfileIsSeparateFromTiming(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	data := []row{{0, []byte("GET / HTTP/1.1\r\nHost: docs.test\r\n\r\n"), "benign"}}
	path := filepath.Join(t.TempDir(), "train.pprof")
	var out bytes.Buffer
	opts := options{cpuProfile: path}
	if err := measure(data, 1, cfg, &out, opts); err != nil {
		t.Fatal(err)
	}
	var result report
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || !result.Settings.Profiling {
		t.Fatal("missing profiling indicator", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	if n, err := io.Copy(io.Discard, z); n == 0 || err != nil {
		t.Fatal("invalid pprof stream", n, err)
	}
	if err := measure(data, 1, cfg, io.Discard, opts); !os.IsExist(err) {
		t.Fatal("must not overwrite a profile", err)
	}
}

func TestAgentCacheCountsPerRun(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	const ua = "Browser/12.0 Example (Release 1)"
	raw := []byte("GET / HTTP/1.1\r\nUser-Agent: " + ua + "\r\n\r\n")
	var out bytes.Buffer
	if err := measure([]row{{0, raw, "benign"}, {1, raw, "benign"}}, 2, cfg, &out, options{agentEntries: 2}); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i := 1; i <= 2; i++ {
		var r report
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if r.Settings.AgentEntries != 2 || r.AgentLookups != 2 || r.AgentHits != 1 || r.AgentBytes != uint64(len(ua)) || r.Run != i {
			t.Fatalf("run %d includes another run or warmup: %+v", i, r)
		}
	}
}

func TestHeaderCacheCountsPerRun(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	const ua, charset = "Browser/1.0 (Client)", "utf-8, unicode-1-1-utf-8;q=0.8"
	raw := []byte("GET / HTTP/1.1\r\nUser-Agent: " + ua + "\r\nAccept-Charset: " + charset + "\r\n\r\n")
	var out bytes.Buffer
	if err := measure([]row{{0, raw, "benign"}, {1, raw, "benign"}}, 2, cfg, &out, options{headerEntries: 256}); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i := 1; i <= 2; i++ {
		var r report
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if r.Run != i || r.Settings.AgentEntries != 0 || r.Settings.HeaderEntries != 256 ||
			r.HeaderLookups != 4 || r.HeaderHits != 2 || r.HeaderBytes != uint64(len(ua)+len(charset)) ||
			r.AgentLookups != 2 || r.AgentHits != 1 || r.AgentBytes != uint64(len(ua)) {
			t.Fatalf("unexpected header totals on run %d: %+v", i, r)
		}
	}
}

func TestContentCostsAndReviewReasons(t *testing.T) {
	for i, reason := range coverageNames {
		if reason.bit != 1<<i {
			t.Fatalf("coverage bit %s out of order", reason.name)
		}
	}
	for i, reason := range reviewNames {
		if reason.bit != 1<<i {
			t.Fatalf("review bit %s out of order", reason.name)
		}
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	data := []row{
		{0, []byte("GET /docs?q=the%20news%20today HTTP/1.1\r\nHost: example.test\r\n\r\n"), "benign"},
		{1, []byte("POST /text HTTP/1.1\r\nContent-Encoding: unsupported\r\nContent-Length: 4\r\n\r\ndata"), "benign"},
	}
	for _, o := range []options{{scores: true}, {normalized: true}, {content: "invalid"}, {content: "compact", agentEntries: 4},
		{content: "detailed", headerEntries: 4}, {agentEntries: 4, headerEntries: 4}} {
		if err := measure(data, 1, cfg, &bytes.Buffer{}, o); err == nil {
			t.Fatal("accepted incompatible settings")
		}
	}
	var n int
	for _, mode := range []string{"compact", "detailed"} {
		var buf, rows bytes.Buffer
		if err := measure(data, 1, cfg, &buf, options{scores: true, normalized: true, content: mode, rows: &rows}); err != nil {
			t.Fatal(err)
		}
		var r report
		if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		var x rowStats
		if err := json.Unmarshal(bytes.Split(rows.Bytes(), []byte{'\n'})[1], &x); err != nil {
			t.Fatal(err)
		}
		if x.ReviewReasons&secvec.ReviewUnsupportedEncoding == 0 || r.ReviewBits[3] != "unsupported_encoding" || x.Issues&secvec.HTTPUnsupportedCoding == 0 || r.IssueBits[18] != "unsupported_coding" {
			t.Fatalf("missing reason map for row: %+v", x)
		}
		if r.Settings.Content != mode || !r.Settings.Scores || r.ScoredProfiles == 0 || n != 0 && r.ScoredProfiles != n ||
			!r.Settings.NormalizedScores || r.ScoredNormalized != 1 ||
			r.ReviewReasons["unsupported_encoding"] != 1 || r.ReviewReasons["coverage_incomplete"] != 1 ||
			r.Verdicts["benign"].Review != 1 {
			t.Fatalf("incorrect profile or review accounting: %+v", r)
		}
		n = r.ScoredProfiles
	}
}

func TestReadAndMeasure(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	one := []byte("GET /?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n")
	two := []byte("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nX")
	var f, j bytes.Buffer
	for i, r := range []row{{0, one, "benign"}, {1, two, "attack"}} {
		if err := json.NewEncoder(&j).Encode(r); err != nil {
			t.Fatal(err)
		}
		var h [9]byte
		h[4] = byte(i)
		binary.BigEndian.PutUint32(h[5:], uint32(len(r.Request)))
		f.Write(h[:])
		f.Write(r.Request)
	}
	size := int64(len(one) + len(two))
	for format, buf := range map[string][]byte{"jsonl": j.Bytes(), "framed": f.Bytes()} {
		if _, e := load(bytes.NewReader(buf), format, size-1, maxRequest); e == nil {
			t.Fatal("truncated a dataset", format)
		}
		data, e := load(bytes.NewReader(buf), format, size, maxRequest)
		if e != nil || len(data) != 2 || data[0].Label != "benign" || data[1].Label != "attack" || !bytes.Equal(data[1].Request, two) {
			t.Fatal(e)
		}
		var out bytes.Buffer
		if e := measure(data, 2, cfg, &out, options{}); e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(out.Bytes(), []byte("example.test")) {
			t.Fatal("content in output")
		}
		d := json.NewDecoder(&out)
		for i := 0; i < 2; i++ {
			var r report
			if e := d.Decode(&r); e != nil {
				t.Fatal(e)
			}
			if r.InputBytes != size || r.CompleteBytes != int64(len(one)) || r.Incomplete != 1 || r.Reasons["body_length"] != 1 || len(r.Reasons) != 1 || r.Settings.MaxDecode != 128<<10 || r.Settings.ContentDecoded || r.Verdicts["benign"].Pass != 1 || r.Verdicts["attack"].Review != 1 || r.QPS <= 0 {
				t.Fatal(r)
			}
		}
	}
	for _, b := range [][]byte{nil, f.Bytes()[:6], f.Bytes()[:9], f.Bytes()[:f.Len()-1], {0, 0, 0, 0, 2, 0, 0, 0, 1, 1}, {0, 0, 0, 0, 1, 255, 255, 255, 255}} {
		if _, e := load(bytes.NewReader(b), "framed", size, maxRequest); e == nil {
			t.Fatal("accepted malformed frames")
		}
	}
	for _, s := range []string{"{}", `{"request":"YQ==","label":"x"}`, `{"request":"bad!"}`} {
		if _, e := load(strings.NewReader(s), "jsonl", size, maxRequest); e == nil {
			t.Fatal("accepted invalid row")
		}
	}
}

func TestWorkerReportAndRows(t *testing.T) {
	cfg, e := secvec.DefaultHTTPScreenConfig()
	if e != nil {
		t.Fatal(e)
	}
	var input, out bytes.Buffer
	for i := 1; i <= 3; i++ {
		b := []byte("GET /?q=private_value HTTP/1.1\r\nHost: foo.test\r\n\r\n")
		h := binary.BigEndian.AppendUint32(nil, uint32(i+7))
		h = binary.BigEndian.AppendUint32(append(h, 0), uint32(len(b)))
		input.Write(h)
		input.Write(b)
	}
	raw := input.Bytes()
	file := filepath.Join(t.TempDir(), "rows.jsonl")
	if e := benchmark(bytes.NewReader(raw), &out, cfg, "framed", int64(len(raw)), 8, 2, file, options{initNs: 1}); e == nil {
		t.Fatal("per-request limit ignored")
	}
	if e := benchmark(bytes.NewReader(raw), &out, cfg, "framed", int64(len(raw)), 1024, 2, file, options{initNs: 1}); e != nil {
		t.Fatal(e)
	}
	rows, err := os.ReadFile(file)
	if err != nil || bytes.Contains(rows, []byte("private_value")) || bytes.Contains(out.Bytes(), []byte("private_value")) {
		t.Fatal("missing or sensitive output", err)
	}
	dec := json.NewDecoder(bytes.NewReader(rows))
	var samples [2][]int64
	for i := 0; i < 3; i++ {
		var r struct {
			ID     uint32
			Ns     []int64
			Fields int
			K      int
		}
		if dec.Decode(&r) != nil || len(r.Ns) != 2 || r.ID != uint32(i+8) || r.Fields != 1 || r.K != 0 {
			t.Fatal(r)
		}
		for j, n := range r.Ns {
			samples[j] = append(samples[j], n)
		}
	}
	reports := json.NewDecoder(&out)
	h := sha256.Sum256(raw)
	rowsHash := sha256.Sum256(rows)
	for j, a := range samples {
		var r report
		if err := reports.Decode(&r); err != nil {
			t.Fatal(err)
		}
		slices.Sort(a)
		if j == 0 && r.RowsSHA256 != hex.EncodeToString(rowsHash[:]) || j > 0 && r.RowsSHA256 != "" {
			t.Fatalf("run %d does not bind the shared timing series correctly", j+1)
		}
		if r.InputSHA256 != hex.EncodeToString(h[:]) || r.Run != j+1 || r.P50 != a[1] || r.P999 != a[2] || r.WorkerHeap < 0 || r.Settings.Workers != 1 || r.WarmN != 3 || r.ByFields[0].Count != 3 || r.ByK[0].Ns != a[0]+a[1]+a[2] || r.CompletePayloadBytes != r.PayloadBytes {
			t.Fatal("summary and rows differ")
		}
		if _, _, ok := offline.ProcessUsage(); ok && (r.CPUNs == nil || r.PeakRSS == nil) {
			t.Fatal("missing resource counters")
		}
	}
	if err := benchmark(bytes.NewReader(raw), &out, cfg, "framed", int64(len(raw)), 1024, 1, file, options{}); err == nil {
		t.Fatal("overwrote an existing file")
	}
	out.Reset()
	if err := benchmark(bytes.NewReader(raw), &out, cfg, "framed", int64(len(raw)), 1024, 1, "", options{}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte("rows_sha256")) {
		t.Fatal("bound a nonexistent row file")
	}
}
