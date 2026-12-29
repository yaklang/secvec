package secvec_tests

import (
	"bytes"
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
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

func TestPayloadObservationDetached(t *testing.T) {
	var s sv.FieldSession
	var sample sv.PayloadObservation
	var content sv.ContentObservation
	type record struct {
		model    sv.PayloadObservation
		content  sv.ContentObservation
		vector   sv.PVec4x
		baseline sv.ContentViews
		spelling ragel.ActionSpelling
		length   int
	}
	var records []record
	var old sv.FieldActionFacts
	for i, raw := range [][]byte{
		[]byte("1100875"), []byte("image_001.png"), []byte("green %41+world"),
		[]byte("a=one&b=two"), []byte("a note about 2*(6-3) and 2+2."),
		bytes.Repeat([]byte("line AB.\n\n"), 260),
		bytes.Repeat([]byte("a"), 2048), bytes.Repeat([]byte("a"), 2049),
		append(bytes.Repeat([]byte("plain field.\n\n"), 1500), bytes.Repeat([]byte("x"), 1800)...),
		bytes.Repeat([]byte("evening %30+tea. "), 4200),
	} {
		var baseline sv.ContentObservation
		if err := baseline.Read(raw, sv.ContentDetailed, true); err != nil {
			t.Fatal(i, err)
		}
		var ref sv.FieldResult
		if err := s.Reset(plans.FlowPayload, 11, func(r sv.FieldResult) { ref = r }); err != nil {
			t.Fatal(err)
		}
		if n, e := s.Feed(raw, true); e != nil || n != len(raw) {
			t.Fatal(i, n, e)
		}
		want, ok := ref.Vector4x()
		if !ok {
			t.Fatal(i, "default projection unavailable", ref.State)
		}
		var result sv.FieldResult
		if e := s.ResetPayloadFacts(11, func(r sv.FieldResult) { result = r }); e != nil {
			t.Fatal(e)
		}
		calls := 0
		if e := s.ObserveActions(func(f sv.FieldActionFacts) {
			calls++
			if i > 0 && sample.Capture(old) {
				t.Fatal("prior lease accepted")
			}
			old = f
			if !f.HasSource || !content.Capture(f.Source, sv.ContentDecodeLimit) || !sample.Capture(f) {
				t.Fatal(i, "missing subscription")
			}
		}); e != nil {
			t.Fatal(e)
		}
		for pos := 0; pos < len(raw); {
			end := min(pos+1+(pos%41), len(raw))
			n, e := s.Feed(raw[pos:end], false)
			if e != nil || n != end-pos {
				t.Fatal(i, pos, e)
			}
			clear(raw[pos:end])
			pos = end
		}
		if _, e := s.Feed(nil, true); e != nil || calls != 1 {
			t.Fatal(i, e, calls)
		}
		if immediate, ok := result.Vector4x(); !ok {
			t.Fatal(i, "subscribed projection unavailable")
		} else {
			requireModelBits(t, immediate[:], want[:])
		}
		flow := s.Coverage().Flow
		if result.Spelling.Reduced || result.Spelling.Sampled {
			if flow.SourceStarts != 1 || flow.SourceBytes != len(raw) {
				t.Fatal(i, "unmeasured source", flow)
			}
		} else if flow.SourceStarts != 0 || flow.SourceBytes != 0 {
			t.Fatal(i, "identical source dispatched twice", flow)
		}
		records = append(records, record{sample, content, want, baseline.Views(), result.Spelling, len(raw)})
		if sample.Capture(old) {
			t.Fatal("lease accepted after commit")
		}
		if _, ok := sample.Vector(); ok {
			t.Fatal("failed capture did not clear receiver")
		}
	}
	if e := s.Reset(plans.FlowPayload, 0, func(sv.FieldResult) {}); e != nil {
		t.Fatal(e)
	}
	if e := s.ObserveActions(func(f sv.FieldActionFacts) {
		if f.HasSource || sample.Capture(f) {
			t.Fatal("opt-in state survived reset")
		}
		if _, yes := f.Actions.ContentStats(); yes {
			t.Fatal("unsubscribed content executed")
		}
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Feed([]byte("after reuse"), true); e != nil {
		t.Fatal(e)
	}
	for i := len(records) - 1; i >= 0; i-- {
		r := &records[i]
		a, b, sp, ok := r.model.Origin()
		if !ok || a != 11 || b != 11+r.length || sp != r.spelling {
			t.Fatal(i, "wrong origin")
		}
		if v := r.content.Views(); !reflect.DeepEqual(v, r.baseline) {
			t.Fatal(i, "content changed")
		}
		x, ok1 := r.model.Vector64()
		y, ok2 := r.model.Vector()
		z, ok3 := r.model.Vector4x()
		if !ok1 || !ok2 || !ok3 {
			t.Fatal(i, "incomplete detached row")
		}
		requireModelBits(t, x[:], r.vector[:64])
		requireModelBits(t, y[:], r.vector[:128])
		requireModelBits(t, z[:], r.vector[:])
	}
	// Recompute from one retained observation concurrently, including the
	// nonterminal and multi-section branches. Races here are real API defects.
	var wg sync.WaitGroup
	for j := 0; j < 3; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range records {
				row, ok := records[i].model.Vector4x()
				if !ok || row != records[i].vector {
					t.Errorf("concurrent row %d", i)
				}
			}
		}()
	}
	wg.Wait()
}

func TestPayloadObservationOwnsInputs(t *testing.T) {
	seen := make(map[reflect.Type]bool)
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Name() {
		case "PVec", "PVec2x", "PVec4x", "FieldResult", "Projection", "ActionFacts", "ActionScalars", "FlowActions", "FlowCursor", "Scratch", "Program", "GrammarStream", "FlowActionPlan", "LiteralProjection":
			t.Fatalf("capture holds %v", typ)
		}
		switch typ.Kind() {
		case reflect.Pointer:
			if typ.Elem().Name() != "coordinateIDs" {
				t.Fatalf("unexpected pointer %v", typ)
			}
			visit(typ.Elem())
		case reflect.Array:
			if typ.Elem().Kind() == reflect.Float32 && typ.Len() >= 128 {
				t.Fatalf("model-shaped result %v", typ)
			}
			visit(typ.Elem())
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				visit(typ.Field(i).Type)
			}
		case reflect.Func, reflect.Slice, reflect.Interface, reflect.Map, reflect.UnsafePointer:
			t.Fatalf("unbounded or executable state %v", typ)
		}
	}
	visit(reflect.TypeOf(sv.PayloadObservation{}))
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
