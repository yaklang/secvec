//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestHTTPEnvelope(t *testing.T) {
	const sample = "GET /demo?q=happy%20day HTTP/1.1\r\nHost: test.invalid\r\n\r\n"
	in := frames(sample, "", sample)
	for _, m := range []string{"http", "shadow"} {
		for _, trusted := range []bool{false, true} {
			s := cli(t, "-mode", m, "-runs", "1", "-workers", "2")
			s.Capture = trusted
			var dst bytes.Buffer
			if err := run(s, bytes.NewReader(in), &dst); err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if r.Groups["media/no-body"].Records != 2 || r.InputBytes != int64(len(sample)*2) || r.PayloadBytes == 0 || r.Selected == 0 || len(r.Models) != 4 {
				t.Fatal(m, r)
			}
			if trusted {
				if r.CompleteBytes != r.InputBytes || r.Incomplete != 1 || r.CompletePayload != r.PayloadBytes {
					t.Fatal(r)
				}
			} else if r.CompleteBytes != 0 || r.Incomplete != 3 || r.Passes != 0 || r.CompletePayload != 0 {
				t.Fatal(r)
			}
		}
	}
}
