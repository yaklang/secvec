//go:build minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func frame(raw string) []byte {
	b := make([]byte, 9, 9+len(raw))
	binary.BigEndian.PutUint32(b[5:], uint32(len(raw)))
	return append(b, raw...)
}
func config(t *testing.T, args ...string) options {
	t.Helper()
	v, err := parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLimits(t *testing.T) {
	for _, args := range [][]string{
		{"-batch", "0"}, {"-workers", "257"}, {"-max-records", "0"},
		{"-capture", "yes"}, {"-reload-every", "1"}, {"-review", "m"},
		{"-max-bytes", "9"}, {"extra"},
		{"-workers", "256", "-passes", "129", "-windows", "file"},
	} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatal("accepted", args)
		}
	}
	raw := frame("a")
	cfg := config(t, "-max-records", "1")
	bad := frame("a")
	bad[4] = 2
	for i, b := range [][]byte{nil, bad, frame(""), raw[:4], raw[:9], append(raw, raw...)} {
		if _, _, err := readRows(bytes.NewReader(b), cfg); err == nil {
			t.Fatal("accepted", i)
		}
	}
	cfg = config(t, "-max-bytes", "10")
	if _, _, err := readRows(bytes.NewReader(frame("ab")), cfg); err == nil {
		t.Fatal("byte cap")
	}
	rows, digest, err := readRows(bytes.NewReader(raw), cfg)
	want := sha256.Sum256(raw)
	if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].raw, []byte("a")) || digest != hex.EncodeToString(want[:]) {
		t.Fatal(rows, digest, err)
	}
}

func TestReloadAndObservation(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "windows")
	cfg := config(t, "-workers", "3", "-passes", "3", "-reload-every", "1", "-review", "../../assets/http_review.svhf", "-admit-bytes", "100", "-capture", "complete", "-gc-every", "2", "-batch", "1", "-windows", private)
	var src bytes.Buffer
	for i := 0; i < 6; i++ {
		for _, s := range []string{"GET /PRIVATE HTTP/1.1\r\nHost: local.invalid\r\n\r\n", "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nx", string(make([]byte, 101))} {
			src.Write(frame(s))
		}
	}
	var dst bytes.Buffer
	runOnce := func(dst io.Writer) error { return run(bytes.NewReader(src.Bytes()), dst, cfg, [32]byte{9}) }
	if err := runOnce(&dst); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dst.Bytes(), []byte("PRIVATE")) {
		t.Fatal("request leaked")
	}
	dec := json.NewDecoder(&dst)
	var first counts
	for i := 0; i < 3; i++ {
		var r report
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = r.counts
		}
		if r.Run != i+1 || r.Version != 1+i%2 || r.counts != first || r.Mismatch != 0 || r.Requests != 18 || r.Incomplete != 12 || r.Denied != 6 || r.AdviceReview != 12 || r.Complete == 0 || r.WouldBlock != 0 || r.GC != (i == 1) || r.GC != (r.PostGC > 0) {
			t.Fatal(r)
		}
	}
	if dec.Decode(&report{}) != io.EOF {
		t.Fatal("extra pass")
	}
	b, err := os.ReadFile(private)
	if err != nil || bytes.Contains(b, []byte("PRIVATE")) || bytes.Count(b, []byte{'\n'}) != 9 {
		t.Fatal("bad export", err)
	}
	if err := runOnce(io.Discard); err == nil {
		t.Fatal("overwrote previous run")
	}
	again, err := os.ReadFile(private)
	if err != nil || !bytes.Equal(b, again) {
		t.Fatal("changed existing run")
	}
	cfg.review = private
	if _, err := configure(cfg); err == nil {
		t.Fatal("accepted wrong review digest")
	}
}

type reject struct{}

func (reject) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPublishOnSuccess(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "w")
	cfg := config(t, "-windows", p)
	in := frame("GET / HTTP/1.1\r\nHost: local.invalid\r\n\r\n")
	if err := run(bytes.NewReader(in), reject{}, cfg, [32]byte{1}); err == nil {
		t.Fatal("ignored write error")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatal("left partial files", err)
	}
	var dst bytes.Buffer
	if err := run(bytes.NewReader(in), &dst, cfg, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	var r report
	if json.NewDecoder(&dst).Decode(&r) != nil || r.Unknown != 1 || r.Complete != 0 || r.Mismatch != 0 {
		t.Fatal(r)
	}
}

// A worker and its serial oracle must enforce the same aggregate and
// per-field limits, including immediately after a plan replacement.
func TestRecordBudget(t *testing.T) {
	for _, args := range [][]string{{"-standard-bytes", "-1"}, {"-record-reserve"}, {"-stage-bytes", "64", "-standard-bytes", "65"}} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	x := strings.Repeat("q", 48)
	var src bytes.Buffer
	appendBody := func(media, body string) {
		src.Write(frame(fmt.Sprintf("POST /catalog HTTP/1.1\r\nHost: shop.example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body)))
	}
	appendBody("text/plain", x+x)
	appendBody("application/json", `{"first":"`+x+`","second":"`+x+`"}`)
	appendBody("application/x-www-form-urlencoded", "first="+x+"&second="+x)
	appendBody("application/json", `{"large":"`+x+x+`","last":"ok"}`)
	for _, tc := range []struct {
		flags []string
		gaps  int
	}{
		{nil, 0},
		{[]string{"-standard-bytes", "64"}, 3},
		{[]string{"-standard-bytes", "64", "-record-reserve"}, 1},
	} {
		args := []string{"-workers", "2", "-batch", "1", "-stage-bytes", "512", "-capture", "complete", "-passes", "2", "-reload-every", "1", "-review", "../../assets/http_review.svhf"}
		opts := config(t, append(args, tc.flags...)...)
		var dst bytes.Buffer
		if err := run(bytes.NewReader(src.Bytes()), &dst, opts, [32]byte{1}); err != nil {
			t.Fatal(err)
		}
		if tc.gaps == 0 && (bytes.Contains(dst.Bytes(), []byte("standard_bytes")) || bytes.Contains(dst.Bytes(), []byte("record_reserve"))) {
			t.Fatal("uniform settings changed")
		}
		dec := json.NewDecoder(&dst)
		for i := 1; i <= 2; i++ {
			var r report
			if err := dec.Decode(&r); err != nil {
				t.Fatal(err)
			}
			if r.Settings != opts.settings || r.Version != i || r.Requests != 4 || r.Mismatch != 0 || r.Incomplete != tc.gaps || r.Certified != 4-tc.gaps || r.Denied != 0 {
				t.Fatalf("budget %v, pass %d: %+v", tc.flags, i, r.counts)
			}
		}
	}
}
