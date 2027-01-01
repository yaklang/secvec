//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"reflect"
	"testing"
)

func TestFamilyCandidatesPayload(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	opts := secvec.PayloadResultOptions{}
	for _, tc := range []struct {
		text  string
		alert bool
	}{
		{"JyBCRSA0Mj00Mi0t", true},
		{"JyBCRSA0Mj00Mg==", false},
		{"42' OR 6+5=11-- cmd /c hostname", true},
		{"2+2=4", false},
		{"image_001.png", false},
	} {
		b := []byte(tc.text)
		ref, err := m.DetectPayloadResult(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		r, err := m.DetectPayloadResultWithCandidates(b, opts)
		if err != nil || !reflect.DeepEqual(r.DetectionResult, ref) || r.Alert != tc.alert {
			t.Fatalf("decision drift for %q: %#v, %#v, %v", tc.text, ref, r, err)
		}
		if !r.Alert && (len(r.Candidates)+len(r.Signals)+len(r.Witnesses) != 0) {
			t.Fatalf("pass leaked candidates: %v", r)
		}
		switch tc.text {
		case "JyBCRSA0Mj00Mi0t":
			a := r.Candidates
			if len(a) != 3 || a[0].Family != secvec.ClassSQLi || a[0].Source != "morpheme.island" ||
				a[0].ModelRank != 1 || a[0].Score <= a[1].Score || a[1].Score < a[2].Score ||
				a[1].ModelRank >= a[2].ModelRank || r.Family != a[0].Family {
				t.Fatalf("island ranking %+v", a)
			}
		case "42' OR 6+5=11-- cmd /c hostname":
			found := map[string]bool{}
			for _, s := range r.Signals {
				if s.FieldIndex != -1 || s.Strength <= 0 || found[s.Family] {
					t.Fatal(s)
				}
				found[s.Family] = true
			}
			if !found[secvec.ClassSQLi] || !found[secvec.ClassCMDi] || len(r.Witnesses) != 0 {
				t.Fatalf("lost independent activations: %+v", r)
			}
		}
	}
}

func TestFamilyCandidatesFusedRanking(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("JyBCRSA0Mj00Mi0t")
	out, err := m.DetectPayloadResultWithCandidates(raw, secvec.PayloadResultOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := out.PayloadModel
	if h == nil || h.Winner == "" || len(h.Candidates) != 3 || h.Score <= h.Candidates[0].Score || h.Candidates[0].Source != "payload.fused" || h.Candidates[0].ModelRank <= 1 {
		t.Fatalf("missing independent payload ranking: %+v", h)
	}
	for i := 1; i < len(h.Candidates); i++ {
		if h.Candidates[i-1].Score < h.Candidates[i].Score || h.Candidates[i-1].ModelRank >= h.Candidates[i].ModelRank {
			t.Fatalf("unstable fused ranking: %+v", h)
		}
	}
	if len(out.Candidates) == 0 || out.Candidates[0].Family != secvec.ClassSQLi || h.Winner == secvec.ClassSQLi {
		t.Fatalf("recovery replaced the model: %+v", out)
	}
	h.Candidates[0].Family = "changed"
	next, err := m.DetectPayloadResultWithCandidates(raw, secvec.PayloadResultOptions{})
	if err != nil || next.PayloadModel == nil || next.PayloadModel.Candidates[0].Family == "changed" {
		t.Fatalf("leaked buffers: %v %+v", err, next)
	}
}
