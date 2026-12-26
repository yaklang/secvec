//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"
)

func TestExecutionTracePreservesSlotIdentity(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	req := []byte("GET /?count=42&order=42&note=quiet%20morning%20in%20summer HTTP/1.1\r\nHost: sample.invalid\r\n\r\n")
	_, _, fields, err := e.TraceHTTPInto(req, &w)
	if err != nil {
		t.Fatal(err)
	}
	if w.execution != nil {
		t.Fatal("trace retained by normal worker")
	}
	byStart := map[int]*FieldExecution{}
	for _, f := range fields {
		if f.Location != LocQuery {
			continue
		}
		if f.Execution == nil || f.Execution.Route == "" {
			t.Fatal("missing execution path")
		}
		if string(f.Raw) == "42" {
			byStart[f.Wire.Start] = f.Execution
			if !f.Execution.ZeroSignal || f.Execution.Minirehs || f.Execution.Route != "pre_stream" {
				t.Errorf("decimal trace: %+v", *f.Execution)
			}
		}
	}
	if len(byStart) != 2 {
		t.Fatalf("wanted two distinct positions, got %d", len(byStart))
	}
	if _, _, _, err = e.TraceHTTPInto([]byte("GET /x?a=planet HTTP/1.1\r\nHost: sample.invalid\r\n\r\n"), &w); err != nil {
		t.Fatal(err)
	}
	for _, old := range byStart {
		if old.Route != "pre_stream" {
			t.Fatal("trace changed on next request")
		}
	}
	rep, err := DiagnoseHTTPIslands(req, "benign")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rep.Fields {
		if x.ZeroSignalSkip != (x.Execution != nil && x.Execution.ZeroSignal) {
			t.Errorf("inconsistent zero-signal claim for field %d", x.Index)
		}
		if x.Execution != nil && x.Execution.Minirehs && x.Execution.Route == "pre_stream" {
			t.Fatal("lost stream provenance")
		}
	}
}

func TestForcedLampDifferencesAreLocal(t *testing.T) {
	a, b := LampBit(LampSQLPredicate), LampBit(LampBracketOverflow)
	normal := []islandDiagFieldEntry{{litMask: a}, {litMask: b}}
	forced := []islandDiagFieldEntry{{yieldMask: a | b}, {yieldMask: b}, {yieldMask: a}}
	if got := forcedDifferences(normal, forced); got != a|b {
		t.Errorf("unrelated lamps hid missing local evidence %x", got)
	}
	if !reflect.DeepEqual(normal, []islandDiagFieldEntry{{litMask: a}, {litMask: b}}) {
		t.Fatal("mutated diagnostic input")
	}
}
