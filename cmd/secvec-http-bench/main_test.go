//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/secvec"
)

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

func TestReadAndMeasure(t *testing.T) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	one := []byte("GET /?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n")
	two := []byte("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nX")
	var f, j bytes.Buffer
	for i, r := range []row{{one, "benign"}, {two, "attack"}} {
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
		if _, e := load(bytes.NewReader(buf), format, size-1); e == nil {
			t.Fatal("truncated a dataset", format)
		}
		data, e := load(bytes.NewReader(buf), format, size)
		if e != nil || len(data) != 2 || data[0].Label != "benign" || data[1].Label != "attack" || !bytes.Equal(data[1].Request, two) {
			t.Fatal(e)
		}
		var out bytes.Buffer
		if e := measure(data, 2, cfg, &out); e != nil {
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
		if _, e := load(bytes.NewReader(b), "framed", size); e == nil {
			t.Fatal("accepted malformed frames")
		}
	}
	for _, s := range []string{"{}", `{"request":"YQ==","label":"x"}`, `{"request":"bad!"}`} {
		if _, e := load(strings.NewReader(s), "jsonl", size); e == nil {
			t.Fatal("accepted invalid row")
		}
	}
}
