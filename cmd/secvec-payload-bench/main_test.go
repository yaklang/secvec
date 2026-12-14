package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func corpus(raw ...string) []byte {
	var b []byte
	for i, v := range raw {
		b = binary.BigEndian.AppendUint32(b, uint32(i))
		b = append(b, byte(i&1))
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return b
}

func TestLengthAndNearestRank(t *testing.T) {
	samples := []int64{50, 10, 30, 20, 40, 60}
	input := [][]byte{nil, make([]byte, 128), make([]byte, 129), make([]byte, 129), make([]byte, 65536), make([]byte, 65537)}
	got := byLength(input, samples)
	expect := []latency{{1, 0, 0, 50, 50, 50, 50}, {1, 1, 128, 10, 10, 10, 10}, {2, 129, 512, 20, 30, 30, 30}, {1, 8193, 65536, 40, 40, 40, 40}, {1, 65537, -1, 60, 60, 60, 60}}
	if !slices.Equal(got, expect) || samples[2] != 30 {
		t.Fatalf("buckets %+v, order %v", got, samples)
	}
	values := make([]int64, 1000)
	for i := range values {
		values[i] = int64(len(values) - i)
	}
	if x := summarize(values, 0, 0); x.P50 != 500 || x.P95 != 950 || x.P99 != 990 || x.P999 != 999 {
		t.Fatal(x)
	}
}

func TestBinaryInputAndAccounting(t *testing.T) {
	for _, dim := range []int{64, 128} {
		const marker = "private-content"
		const size = int64(2*len(marker) + 2)
		raw := corpus("", marker, "\x00\xff", marker)
		sum := sha256.Sum256(raw)
		var dst bytes.Buffer
		if err := benchmark(options{dim: dim, runs: 2, records: 4, budget: size, limit: 64}, bytes.NewReader(raw), &dst); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(dst.Bytes(), []byte(marker)) {
			t.Fatal("included input contents")
		}
		dec := json.NewDecoder(&dst)
		for round := 1; round <= 2; round++ {
			var r report
			if err := dec.Decode(&r); err != nil {
				t.Fatal(err)
			}
			if r.SHA256 != hex.EncodeToString(sum[:]) || r.Dim != dim || r.Run != round ||
				r.Records != 4 || r.Alert+r.Review+r.Pass != 4 || r.Incomplete != 1 || r.Review < 1 ||
				r.Input != size || r.Complete != r.Input || r.Segments != 3 ||
				r.Overall.Count != 4 || len(r.Sizes) != 2 || r.Mbit != r.FullMbit ||
				r.NsPerByte == nil || r.Elapsed <= 0 || r.QPS <= 0 || r.Mbit <= 0 {
				t.Fatalf("wrong accounting %+v", r)
			}
		}
		if err := dec.Decode(&report{}); err != io.EOF {
			t.Fatalf("unexpected output %v", err)
		}
	}
}

func TestNoTruncation(t *testing.T) {
	o := options{dim: 128, runs: 1, records: 2, budget: 4, limit: 3}
	invalid := corpus("x")
	invalid[4] = 2
	for _, raw := range [][]byte{nil, corpus("abc")[:11], {0, 0}, invalid, corpus("a", "b", ""), corpus("abcd"), corpus("aa", "aaa")} {
		var dst bytes.Buffer
		if err := benchmark(o, bytes.NewReader(raw), &dst); err == nil || dst.Len() != 0 {
			t.Errorf("accepted invalid input with %d bytes", len(raw))
		}
	}
	for _, bad := range []options{{128, 0, 1, 100, 10, false, ""}, {96, 1, 1, 100, 10, false, ""}, {64, 1, -1, 100, 10, false, ""}, {128, 1, 1, 0, 10, false, ""}, {128, 1, 1, 100, 0, false, ""}} {
		if err := benchmark(bad, bytes.NewReader(corpus("a")), io.Discard); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	var out bytes.Buffer
	if err := benchmark(o, bytes.NewReader(corpus("")), &out); err != nil {
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Records != 1 || r.Incomplete != 1 || r.Pass != 0 || r.Review != 1 || r.NsPerByte != nil {
		t.Fatalf("empty frame: %+v, %v", r, err)
	}
}

func TestRankedBench(t *testing.T) {
	data := corpus("private example", "", "a+b")
	o := options{dim: 128, runs: 2, records: 3, budget: 256, limit: 128, result: true}
	run := func() (r report, err error) {
		var dst bytes.Buffer
		if err = benchmark(o, bytes.NewReader(data), &dst); err != nil {
			return
		}
		if bytes.Contains(dst.Bytes(), []byte("private")) {
			t.Fatal("included private input")
		}
		err = json.NewDecoder(&dst).Decode(&r)
		return
	}
	a, err := run()
	if err != nil || a.Source != "payload_evidence" || a.ModelSHA != "" {
		t.Fatal(a, err)
	}
	p := filepath.Join(t.TempDir(), "example.rank")
	o.rankModel, o.result = p, false
	if _, err = run(); err == nil {
		t.Fatal("accepted missing model")
	}
	for _, magic := range []string{"", "bad", "SVVRNK01", "SVSEMR01", "SVPRNK01"} {
		if err = os.WriteFile(p, []byte(magic), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = run(); err == nil {
			t.Fatalf("accepted invalid model %q", magic)
		}
	}
	b := binary.LittleEndian.AppendUint16([]byte("SVPRNK01"), 184)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = append(b, make([]byte, 32)...)
	b = append(b, 1, 255, 0, 0)
	b = binary.LittleEndian.AppendUint64(b, 0)
	h := sha256.Sum256(b)
	b = append(b, h[:]...)
	if err = os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	h = sha256.Sum256(b)
	z, err := run()
	if err != nil || z.ModelSHA != hex.EncodeToString(h[:]) || z.Source != "payload_ranking" || z.SHA256 != a.SHA256 || z.Alert != a.Alert || z.Review != a.Review || z.Complete != a.Complete || z.Incomplete != a.Incomplete {
		t.Fatal(z, err)
	}
}
