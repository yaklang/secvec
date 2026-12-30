package secvec_tests

import (
	"github.com/yaklang/secvec"
	"math"
	"testing"
)

func TestFamilyRankingOwnership(t *testing.T) {
	var rank secvec.FamilyRanking
	labels := []string{"alpha", "beta"}
	scores := []float64{2, 2}
	if !rank.ObserveIsland("head", labels, scores, 0, 2) || rank.Pending() != 2 {
		t.Fatal("model output not acquired")
	}
	rank.Attach(4, secvec.LocBody, secvec.IslandAssessment{})
	if rank.Pending() != 0 || rank.FieldCount() != 0 {
		t.Fatal("unavailable result retained")
	}
	if !rank.ObserveIsland("head", labels, scores, 0, 2) {
		t.Fatal("reused head")
	}
	rank.Attach(4, secvec.LocBody, secvec.IslandAssessment{Available: true, Family: "alpha", Score: .5})
	if rank.Pending() != 0 || rank.FieldCount() != 1 {
		t.Fatal("field attachment")
	}
	for _, test := range []struct {
		best   int
		den    float64
		logits []float64
	}{
		{-1, 2, scores}, {2, 2, scores}, {0, 2, scores[:1]}, {0, 0, scores}, {0, math.NaN(), scores}, {0, 2, []float64{3, math.Inf(1)}},
	} {
		if rank.ObserveIsland("head", labels, test.logits, test.best, test.den) || rank.Pending() != 0 || rank.FieldCount() != 1 {
			t.Fatal("invalid head changed attached fields")
		}
	}
	rank.AddSignal(secvec.FamilySignal{Family: "alpha", Strength: 1})
	got := rank.Signals()
	if len(got) != 1 {
		t.Fatal("missing evidence")
	}
	got[0].Strength = 0
	if rank.Signals()[0].Strength != 1 {
		t.Fatal("borrowed result")
	}
	var d secvec.DetectionResult
	d.Alert = true
	d.Coverage.Complete = true
	d.Family = "alpha"
	cls := []secvec.ClassEntry{{Meta: secvec.ClassMeta{Name: "alpha", IsAttack: true}}}
	if !rank.ObservePayload(cls, scores[:1]) || rank.For(d).PayloadModel == nil {
		t.Fatal("missing payload ranking")
	}
	if rank.ObservePayload(cls, nil) || rank.For(d).PayloadModel != nil {
		t.Fatal("stale payload result")
	}
}
