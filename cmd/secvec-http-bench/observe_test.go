//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestObservePaired(t *testing.T) {
	var data []byte
	for i := 0; i < 3; i++ {
		req := []byte("GET /docs HTTP/1.1\r\nHost: docs.test\r\n\r\n")
		data = binary.BigEndian.AppendUint32(data, uint32(i))
		data = append(data, byte(i%2))
		data = binary.BigEndian.AppendUint32(data, uint32(len(req)))
		data = append(data, req...)
	}
	call := func(args ...string) serialResult {
		var dst bytes.Buffer
		if err := observeHTTP(args, bytes.NewReader(data), &dst); err != nil {
			t.Fatal(err)
		}
		var r serialResult
		if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(dst.Bytes(), []byte("docs.test")) || r.Calls != 3 || r.Bytes != len(data)-27 || r.TimeNs <= 0 ||
			r.RawMbps != float64(r.Bytes)*8000/float64(r.TimeNs) || len(r.DecisionSHA256) != 64 ||
			r.P50 > r.P95 || r.P95 > r.P99 || r.P99 > r.P999 || r.Observation != nil {
			t.Fatal("invalid measurement")
		}
		return r
	}
	path := filepath.Join(t.TempDir(), "run.pprof")
	a := call()
	b := call("-mode=cpu", "-cpuprofile", path)
	if a.Mode != "off" || b.Mode != "cpu" || a.DecisionSHA256 != b.DecisionSHA256 || a.InputSHA256 != b.InputSHA256 {
		t.Fatal("unequal paired runs")
	}
	if f, e := os.Stat(path); e != nil || f.Size() == 0 {
		t.Fatal("missing profile")
	}
	for _, args := range [][]string{{"-mode=cpu", "-cpuprofile", path}, {"-mode=cpu"}, {"-mode=stages"}, {"-mode=passes"}, {"-cpuprofile", path}, {"-mode=unknown"}} {
		if err := observeHTTP(args, bytes.NewReader(data), io.Discard); err == nil {
			t.Fatalf("invalid flags accepted %v", args)
		}
	}
}
