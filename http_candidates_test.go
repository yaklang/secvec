//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestFamilyCandidatesHTTPIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const encoded = "JyBCRSA0Mj00Mi0t"
	const second = "cmd%20%2Fc%20hostname"
	var held CandidateResult
	var previous string
	for _, tc := range []struct {
		a, b    string
		witness int
	}{
		{encoded, second, 0}, {second, encoded, 1},
		{"ordinary", second, -1}, {encoded, "ordinary", -1},
		{encoded[:8], encoded[8:], -1},
	} {
		raw := []byte("GET /records?left=" + tc.a + "&right=" + tc.b + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		_, sh, ref, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		_, ssh, r, err := d.ShadowResultWithCandidatesInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(sh, ssh) || !reflect.DeepEqual(ref, r.DetectionResult) || w.families != nil {
			t.Fatalf("shadow drift: %+v, %+v, %v", ref, r, err)
		}
		direct, err := d.DetectResultWithCandidatesInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(direct, r) || w.families != nil {
			t.Fatalf("direct result differs: %+v, %+v, %v", direct, r, err)
		}
		if tc.witness >= 0 {
			if r.Family != ClassCMDi || len(r.Candidates) != 1 || r.Candidates[0].Family != ClassCMDi || len(r.Witnesses) != 1 {
				t.Fatalf("different heads must remain separate: %+v", r)
			}
			a := r.Witnesses[0]
			if a.Family != ClassSQLi || a.Location != LocQuery || !a.Decoded || a.FieldIndex != tc.witness || r.Evidence.Field.Index == a.FieldIndex ||
				a.Start < 0 || a.End > len(raw) || a.Start >= a.End || string(raw[a.Start:a.End]) != encoded {
				t.Fatalf("wrong source span: %+v", a)
			}
			if previous == "" {
				held = r
				v, _ := json.Marshal(held)
				previous = string(v)
			}
		} else if len(r.Witnesses) != 0 || tc.a == encoded[:8] && (r.Alert || len(r.Candidates) > 0) {
			t.Fatalf("joined fields or stale witness: %+v", r)
		}
		partial, err := d.DetectResultWithCandidatesInto(raw, cfg, nil, w, HTTPInputPartial)
		if err != nil || partial.Coverage.Complete || len(partial.Candidates)+len(partial.Signals)+len(partial.Witnesses) != 0 {
			t.Fatalf("partial diagnostics: %+v, %v", partial, err)
		}
	}
	if v, _ := json.Marshal(held); string(v) != previous {
		t.Fatalf("borrowed diagnostic changed: %s", v)
	}
	if r, err := d.DetectResultWithCandidatesInto(nil, cfg, nil, nil, HTTPInputComplete); err == nil || !r.Review {
		t.Fatalf("missing workspace: %v %v", r, err)
	}
	if _, _, r, err := d.ShadowResultWithCandidatesInto(nil, cfg, nil, w, HTTPInputPartial+1); err == nil || !r.Review || w.families != nil {
		t.Fatalf("error path: %v %v", r, err)
	}
}
