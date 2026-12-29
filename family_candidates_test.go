package secvec

import (
	"math"
	"reflect"
	"testing"
)

func TestFamilyCandidatesKeepModelScale(t *testing.T) {
	var trace familyTrace
	rows := []islandWeightRow{{Label: ClassSQLi}, {Label: "other"}, {Label: ClassXSS}, {Label: "benign"}, {Label: ClassCMDi}, {Label: ClassSSRF}}
	scores := []float64{4, 3, 1, 1, 1, 2}
	var den float64
	for _, v := range scores {
		den += math.Exp(v - scores[0])
	}
	trace.observe("fixture", rows, scores, 0, den)
	trace.accept(-1, "", islandDecision{family: ClassSQLi, strength: float32(1 / den)})
	var r DetectionResult
	r.Alert, r.Coverage.Complete, r.Family = true, true, ClassSQLi
	got := trace.result(r).Candidates
	want := []FamilyCandidate{
		{ClassSQLi, "fixture", float32(1 / den), 1},
		{ClassSSRF, "fixture", float32(math.Exp(-2) / den), 3},
		{ClassXSS, "fixture", float32(math.Exp(-3) / den), 4},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rank, stable tie or scale changed: %v, want %v", got, want)
	}
	r.Family = ClassXSS
	if trace.result(r).Candidates != nil {
		t.Fatal("runner-up inherited the winning model")
	}
	trace.observe("fixture", rows, scores, 0, den)
	trace.accept(0, LocQuery, islandDecision{family: ClassSQLi, strength: .01})
	trace.observe("fixture", rows, scores, 1, den)
	if trace.pending.n != 0 || len(trace.heads) != 0 {
		t.Fatal("rejected hypothesis was retained")
	}
}

func TestFamilySignalsBoundAndReplace(t *testing.T) {
	var trace familyTrace
	for i, s := range []string{"a", "b", "c", "d", "c", "a"} {
		trace.signal(FamilySignal{Family: s, FieldIndex: i, Strength: []float32{2, 1, 1, 3, 4, 1}[i]})
	}
	for i, index := range []int{4, 3, 0} {
		if trace.signals[i].FieldIndex != index {
			t.Fatal(trace.signals)
		}
	}
}

func TestPayloadFamilyRankingBeforeRecovery(t *testing.T) {
	var trace familyTrace
	classes := []ClassEntry{{Meta: ClassMeta{Name: "data"}}, {Meta: ClassMeta{Name: ClassSQLi, IsAttack: true}}, {Meta: ClassMeta{Name: ClassCMDi, IsAttack: true}}}
	trace.observePayload(classes, []float64{.90, .02, .08})
	var r DetectionResult
	r.Alert, r.Coverage.Complete, r.Family = true, true, ClassSQLi
	out := trace.result(r)
	h := out.PayloadModel
	if h == nil || h.Winner != "data" || h.Score != .90 || len(h.Candidates) != 2 || h.Candidates[0].ModelRank != 2 ||
		h.Candidates[0].Family != ClassCMDi || h.Candidates[1].Score != .02 || len(out.Candidates) > 0 || out.Family != ClassSQLi {
		t.Fatalf("different heads were mixed: %+v", out)
	}
	r.Coverage.Complete = false
	if trace.result(r).PayloadModel != nil {
		t.Fatal("incomplete model surfaced")
	}
}
