//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestFamilyCandidatesHTTPIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const encoded = "JyBCRSA0Mj00Mi0t"
	const second = "cmd%20%2Fc%20hostname"
	var held secvec.CandidateResult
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
		_, sh, ref, err := d.ShadowResultInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		_, ssh, r, err := d.ShadowResultWithCandidatesInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(sh, ssh) || !reflect.DeepEqual(ref, r.DetectionResult) || w.TraceState().Families {
			t.Fatalf("shadow drift: %+v, %+v, %v", ref, r, err)
		}
		direct, err := d.DetectResultWithCandidatesInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(direct, r) || w.TraceState().Families {
			t.Fatalf("direct result differs: %+v, %+v, %v", direct, r, err)
		}
		if tc.witness >= 0 {
			if r.Family != secvec.ClassCMDi || len(r.Candidates) != 1 || r.Candidates[0].Family != secvec.ClassCMDi || len(r.Witnesses) != 1 {
				t.Fatalf("different heads must remain separate: %+v", r)
			}
			a := r.Witnesses[0]
			if a.Family != secvec.ClassSQLi || a.Location != secvec.LocQuery || !a.Decoded || a.FieldIndex != tc.witness || r.Evidence.Field.Index == a.FieldIndex ||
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
		partial, err := d.DetectResultWithCandidatesInto(raw, cfg, nil, w, secvec.HTTPInputPartial)
		if err != nil || partial.Coverage.Complete || len(partial.Candidates)+len(partial.Signals)+len(partial.Witnesses) != 0 {
			t.Fatalf("partial diagnostics: %+v, %v", partial, err)
		}
	}
	if v, _ := json.Marshal(held); string(v) != previous {
		t.Fatalf("borrowed diagnostic changed: %s", v)
	}
	if r, err := d.DetectResultWithCandidatesInto(nil, cfg, nil, nil, secvec.HTTPInputComplete); err == nil || !r.Review {
		t.Fatalf("missing workspace: %v %v", r, err)
	}
	if _, _, r, err := d.ShadowResultWithCandidatesInto(nil, cfg, nil, w, secvec.HTTPInputPartial+1); err == nil || !r.Review || w.TraceState().Families {
		t.Fatalf("error path: %v %v", r, err)
	}
}
