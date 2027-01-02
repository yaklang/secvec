//go:build minirehs_regions

package main

import (
	"bytes"
	"compress/gzip"

	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"testing"
	"time"

	"github.com/yaklang/secvec"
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
