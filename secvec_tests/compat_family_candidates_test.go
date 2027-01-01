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
		{Family: secvec.ClassSQLi, Source: "fixture", Score: float32(1 / den), ModelRank: 1},
		{Family: secvec.ClassSSRF, Source: "fixture", Score: float32(math.Exp(-2) / den), ModelRank: 3},
		{Family: secvec.ClassXSS, Source: "fixture", Score: float32(math.Exp(-3) / den), ModelRank: 4},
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
