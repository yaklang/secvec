package secvec

import (
	"strings"
	"testing"
)

func TestCommittedQueryFormConflict(t *testing.T) {
	q := func(k, v string) httpParamRef { return httpParamRef{LocQuery, k, v} }
	b := func(k, v string) httpParamRef { return httpParamRef{LocBody, k, v} }
	for _, tc := range []struct {
		fields []httpParamRef
		want   int
	}{
		{[]httpParamRef{b("p", "first"), q("p", "later")}, 0},
		{[]httpParamRef{q("p", ""), q("p", "x"), b("p", "x"), b("P", "y"), b("p", "")}, 0},
		{[]httpParamRef{q("p", "x"), q("p", "y"), b("p", "x"), b("p", "z")}, 3},
		{[]httpParamRef{q("p", "x"), b("p", "x"), b("p", "y")}, 3},
		{[]httpParamRef{q("role", "a"), b("role", "b"), q("ADMIN", "1"), b("ADMIN", "2")}, 0},
		{[]httpParamRef{q("_v", "a"), b("_v", "b"), q("d.0", "x"), b("d.0", "y")}, 0},
		{[]httpParamRef{q("a-b", "x"), {LocHeader, "a-b", "y"}, b("a-b", "y")}, 3},
		{[]httpParamRef{q(strings.Repeat("z", 34), "x"), b(strings.Repeat("z", 34), "y")}, 0},
		{[]httpParamRef{q(strings.Repeat("z", 33), "x"), b(strings.Repeat("z", 33), "y")}, 2},
	} {
		pb := httpParamBatch{slots: tc.fields}
		if got := findCrossLocationQueryFormConflict(&pb); got != tc.want || pb.stats.Incomplete {
			t.Errorf("fields %v, got %d, want %d", tc.fields, got, tc.want)
		}
	}
}

func TestQueryFormWorkspaceReuse(t *testing.T) {
	var pb httpParamBatch
	for i := 0; i < 24; i++ {
		pb.slots = append(pb.slots, httpParamRef{LocQuery, string(rune('a' + i)), "value"})
	}
	pb.slots = append(pb.slots, httpParamRef{LocBody, "x", "other"})
	want := len(pb.slots)
	n := testing.AllocsPerRun(100, func() {
		if findCrossLocationQueryFormConflict(&pb) != want {
			t.Fatal("lost differing value")
		}
	})
	if n != 0 {
		t.Fatal(n)
	}
	pb.slots = pb.slots[want-1:]
	if findCrossLocationQueryFormConflict(&pb) != 0 {
		t.Fatal("retained earlier query")
	}
}
