package secvec

import (
	"github.com/yaklang/minirehs/ragel"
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
		var ledger ragel.FieldBindings
		pb := httpParamBatch{slots: tc.fields}
		if got := compareParameterValues(&pb, &ledger); got != tc.want || pb.stats.Incomplete {
			t.Errorf("fields %v, got %d, want %d", tc.fields, got, tc.want)
		}
	}
}

func TestQueryFormWorkspaceReuse(t *testing.T) {
	var ledger ragel.FieldBindings
	var pb httpParamBatch
	for i := 0; i < 24; i++ {
		pb.slots = append(pb.slots, httpParamRef{LocQuery, string(rune('a' + i)), "value"})
	}
	pb.slots = append(pb.slots, httpParamRef{LocBody, "x", "other"})
	want := len(pb.slots)
	n := testing.AllocsPerRun(100, func() {
		if compareParameterValues(&pb, &ledger) != want {
			t.Fatal("lost differing value")
		}
	})
	if n != 0 {
		t.Fatal(n)
	}
	pb.slots = pb.slots[want-1:]
	if compareParameterValues(&pb, &ledger) != 0 {
		t.Fatal("retained earlier query")
	}
}

// A test fixture supplies the same bounded, exact-key policy to the generic
// assignment ledger. No raw request or body is available to this reducer.
func compareParameterValues(pb *httpParamBatch, ledger *ragel.FieldBindings) int {
	ledger.Reset(len(pb.slots))
	defer ledger.Reset(0)
	for i, j := range pb.slots {
		if j.name == "" || len(j.name) > maxPairIdentifier || j.name[0] == '_' || j.value == "" {
			continue
		}
		switch j.loc {
		case LocQuery:
			if ledger.Bind(j.name, j.value) != 0 {
				pb.stats.mark(HTTPFieldLimit)
			}
		case LocBody:
			if pairKeyForms.Classify([]byte(j.name)) != pairIdentifier {
				continue
			}
			seen, different, status := ledger.Compare(j.name, j.value)
			if status != 0 {
				pb.stats.mark(HTTPFieldLimit)
			}
			if seen && different {
				return i + 1
			}
		}
	}
	return 0
}
