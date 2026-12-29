package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestOperatorEvidenceCoordinates(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text, track string
		end         int
	}{
		{"item UNION SELECT city FROM directory", "raw", 18},
		{"item %55%4e%49%4f%4e %53%45%4c%45%43%54 city FROM directory", "decoded", 40},
	} {
		raw := []byte(tc.text)
		report := secvec.ExplainPayloadEvidence2x(raw, m)
		found := false
		for _, e := range report.Evidence {
			if e.ByteStart < 0 || e.ByteEnd > len(raw) || e.ByteStart >= e.ByteEnd || e.Chain == "" {
				t.Fatalf("bad source range %+v", e)
			}
			if e.Chain == "sql_union_core" && e.Track == tc.track && e.ByteStart == 5 && e.ByteEnd == tc.end {
				found = true
			}
		}
		if !found {
			t.Errorf("%s span missing: %+v", tc.track, report.Evidence)
		}
	}
}
