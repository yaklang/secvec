package secvec_tests

import (
	"bytes"
	"math"

	"testing"

	sv "github.com/yaklang/secvec"
)

func requireModelBits(t *testing.T, got, want []float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d, want %d coordinates", len(got), len(want))
	}
	for i, v := range got {
		if math.Float32bits(v) != math.Float32bits(want[i]) {
			t.Fatalf("width %d first differing coordinate %d", len(got), i)
		}
	}
}

var projectedResult sv.PVec4x

func TestPayloadObservationAllocation(t *testing.T) {
	input := bytes.Repeat([]byte("example%21+text. "), 145)
	var s sv.FieldSession
	var o sv.PayloadObservation
	f := func(sv.FieldResult) {}
	g := func(f sv.FieldActionFacts) {
		if !o.Capture(f) {
			t.Fatal("missing observation")
		}
	}
	run := func() {
		if e := s.ResetPayloadFacts(1, f); e != nil {
			t.Fatal(e)
		}
		if e := s.ObserveActions(g); e != nil {
			t.Fatal(e)
		}
		if _, e := s.Feed(input, true); e != nil {
			t.Fatal(e)
		}
		var ok bool
		projectedResult, ok = o.Vector4x()
		if !ok {
			t.Fatal("not projected")
		}
	}
	run()
	if n := testing.AllocsPerRun(50, run); n != 0 {
		t.Fatalf("warm capture and projection allocations %v", n)
	}
}
