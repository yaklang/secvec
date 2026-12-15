//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/yaklang/secvec"
)

func TestResultReplay(t *testing.T) {
	for _, args := range [][]string{
		{"-result", "-shadow", "partial"}, {"-capture", "complete"}, {"-result", "-capture", "yes"},
		{"-mode", "payload", "-result", "-capture", "unknown"}, {"-result", "-field-spans"},
		{"-result", "-selection-probe", "wire"}, {"-result", "-field-names"},
		{"-mode", "payload", "-structure", "all", "-result", "-structure-evidence"},
		{"-mode", "http", "-result", "-view-rank", "views"},
		{"-mode", "http", "-result", "-semantic-rank", "grams"},
		{"-mode", "payload", "-semantic-rank", "grams"},
		{"-mode", "payload", "-result", "-semantic-rank", "grams", "-dim", "64"},
		{"-mode", "payload", "-result", "-semantic-rank", "grams", "-view-rank", "views"},
		{"-mode", "payload", "-result", "-semantic-rank", "grams", "-payload-rank", "payload"},
		{"-mode", "payload", "-result", "-semantic-rank", "grams", "-structure", "all"},
		{"-mode", "payload", "-view-rank", "views"},
		{"-mode", "payload", "-view-rank", "views", "-result", "-dim", "64"},
		{"-mode", "payload", "-view-rank", "views", "-result", "-payload-rank", "other"},
		{"-mode", "payload", "-view-rank", "views", "-result", "-structure", "all"},
	} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatal("accepted", args)
		}
	}
	for _, args := range [][]string{
		{"-result"}, {"-result", "-capture", "complete", "-structure", "all"}, {"-result", "-capture", "partial"},
		{"-mode", "payload", "-result", "-dim", "64"}, {"-mode", "payload", "-result", "-structure", "all"},
	} {
		o, err := parse(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		src := "private note"
		want := secvec.PayloadEvidenceRisk
		if o.mode == "http" {
			src = "GET /?tag=private%20note HTTP/1.1\r\nHost: site.invalid\r\n\r\n"
			want = secvec.HTTPRequestRisk
		}
		raw := append(framed(1, 0, src), framed(2, 1, "")...)
		var out bytes.Buffer
		if err = run(o, bytes.NewReader(raw), &out); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"private", "input_sha256", "attack_probability", "shadow", "recommendation"} {
			if bytes.Contains(out.Bytes(), []byte(key)) {
				t.Fatal("unexpected metadata", key)
			}
		}
		dec := json.NewDecoder(&out)
		for i := range 2 {
			var row resultRecord
			if err := dec.Decode(&row); err != nil {
				t.Fatal(err)
			}
			r := row.Result
			complete := i == 0 && (o.mode == "payload" || o.capture == "complete")
			if row.Schema != "secvec.result.v1" || row.ID != uint32(i+1) || row.Y != byte(i) || row.Input != o.capture ||
				r.Coverage.Complete != complete || row.Incomplete == complete || r.Alert != row.Alert || r.Review != row.Review ||
				r.Coverage.InputBytes != row.Bytes || r.Coverage.PayloadBytes != row.PayloadBytes {
				t.Fatalf("inconsistent observation %+v", row)
			}
			if i == 0 && r.RiskSource != want || i == 1 && (r.RiskSource != "" || !r.ShouldReview(secvec.DetectionPolicy{})) {
				t.Fatalf("wrong risk source %+v", r)
			}
			if o.mode == "payload" && (r.Syntax != nil) != (i == 0 && o.structure == "all") {
				t.Fatal("missing or stale syntax")
			}
		}
	}
}
