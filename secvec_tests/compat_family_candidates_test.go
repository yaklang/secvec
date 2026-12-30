package secvec_tests

import (
	"math"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestFamilyCandidatesKeepModelScale(t *testing.T) {
	var trace secvec.FamilyRanking
	rows := []string{secvec.ClassSQLi, "other", secvec.ClassXSS, "benign", secvec.ClassCMDi, secvec.ClassSSRF}
	scores := []float64{4, 3, 1, 1, 1, 2}
	var den float64
	for _, v := range scores {
		den += math.Exp(v - scores[0])
	}
	if !trace.ObserveIsland("fixture", rows, scores, 0, den) {
		t.Fatal("invalid fixture")
	}
	trace.Attach(-1, "", secvec.IslandAssessment{Available: true, Family: secvec.ClassSQLi, Score: float32(1 / den)})
	var r secvec.DetectionResult
	r.Alert, r.Coverage.Complete, r.Family = true, true, secvec.ClassSQLi
	got := trace.For(r).Candidates
	want := []secvec.FamilyCandidate{
		{secvec.ClassSQLi, "fixture", float32(1 / den), 1},
		{secvec.ClassSSRF, "fixture", float32(math.Exp(-2) / den), 3},
		{secvec.ClassXSS, "fixture", float32(math.Exp(-3) / den), 4},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rank, stable tie or scale changed: %v, want %v", got, want)
	}
	r.Family = secvec.ClassXSS
	if trace.For(r).Candidates != nil {
		t.Fatal("runner-up inherited the winning model")
	}
	if !trace.ObserveIsland("fixture", rows, scores, 0, den) {
		t.Fatal("invalid fixture")
	}
	trace.Attach(0, secvec.LocQuery, secvec.IslandAssessment{Available: true, Family: secvec.ClassSQLi, Score: .01})
	if !trace.ObserveIsland("fixture", rows, scores, 1, den) {
		t.Fatal("invalid fixture")
	}
	if trace.Pending() != 0 || trace.FieldCount() != 0 {
		t.Fatal("rejected hypothesis was retained")
	}
}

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

func TestFamilySignalsBoundAndReplace(t *testing.T) {
	var trace secvec.FamilyRanking
	for i, s := range []string{"a", "b", "c", "d", "c", "a"} {
		trace.AddSignal(secvec.FamilySignal{Family: s, FieldIndex: i, Strength: []float32{2, 1, 1, 3, 4, 1}[i]})
	}
	for i, index := range []int{4, 3, 0} {
		if trace.Signals()[i].FieldIndex != index {
			t.Fatal(trace.Signals())
		}
	}
}

func TestPayloadFamilyRankingBeforeRecovery(t *testing.T) {
	var trace secvec.FamilyRanking
	classes := []secvec.ClassEntry{{Meta: secvec.ClassMeta{Name: "data"}}, {Meta: secvec.ClassMeta{Name: secvec.ClassSQLi, IsAttack: true}}, {Meta: secvec.ClassMeta{Name: secvec.ClassCMDi, IsAttack: true}}}
	if !trace.ObservePayload(classes, []float64{.90, .02, .08}) {
		t.Fatal("payload fixture")
	}
	var r secvec.DetectionResult
	r.Alert, r.Coverage.Complete, r.Family = true, true, secvec.ClassSQLi
	out := trace.For(r)
	h := out.PayloadModel
	if h == nil || h.Winner != "data" || h.Score != .90 || len(h.Candidates) != 2 || h.Candidates[0].ModelRank != 2 ||
		h.Candidates[0].Family != secvec.ClassCMDi || h.Candidates[1].Score != .02 || len(out.Candidates) > 0 || out.Family != secvec.ClassSQLi {
		t.Fatalf("different heads were mixed: %+v", out)
	}
	r.Coverage.Complete = false
	if trace.For(r).PayloadModel != nil {
		t.Fatal("incomplete model surfaced")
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
