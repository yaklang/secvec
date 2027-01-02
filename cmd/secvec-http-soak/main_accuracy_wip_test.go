//go:build minirehs_regions && secvec_accuracy_wip

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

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
