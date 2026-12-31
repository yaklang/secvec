package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func TestAssignmentPlanCompiles(t *testing.T) {
	a, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plans.Assignment(plans.FlowCookie, a.plan); err == nil {
		t.Fatal("accepted a non-assignment flow")
	}
	// A full subscription, without the optional short-action view,
	// exercises the action byte limit on the joined assignment.
	full, err := (PayloadActionOptions{InlineDecode: true, Morphology: true}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	var join ragel.FormJoin
	if _, ok := join.Output(); ok {
		t.Fatal("unbound assignment produced evidence")
	}
	for _, tc := range []struct {
		kind       ragel.FlowKind
		components ragel.FormComponents
		role       ragel.Role
	}{{plans.FlowQuery, plans.Query(), plans.QueryAssignment}, {plans.FlowForm, plans.FormData(), plans.FormAssignment}} {
		if p, err := plans.Assignment(tc.kind, a.plan); err != nil || p == nil {
			t.Fatalf("source %d: %v", tc.kind, err)
		}
		plan, err := plans.Assignment(tc.kind, full)
		if err != nil || plan == nil {
			t.Fatalf("source %d: %v", tc.kind, err)
		}
		var reader ragel.FormReader
		// Rebind after real overflow. The next transaction cannot retain
		// an old status, a pending action or a previously selected pair.
		for _, item := range []struct {
			input              string
			selected, overflow bool
		}{
			{"constructor=" + strings.Repeat("a", 65537), true, true},
			{"color=blue", false, false},
			{"constructor=blue", true, false},
		} {
			if err := reader.Reset(formFields, 31, tc.components, nil); err != nil {
				t.Fatal(err)
			}
			if err := reader.Join(plan, &join); err != nil {
				t.Fatal(err)
			}
			if _, ok := join.Output(); ok || join.Stats() != (ragel.FlowStats{}) {
				t.Fatal("stale transaction status")
			}
			var ev ragel.FormEvent
			n, done, err := reader.Next([]byte(item.input), true, &ev)
			if err != nil || !done || n != len(item.input) {
				t.Fatalf("consumed %d, done %t, err %v", n, done, err)
			}
			out, ok := join.Output()
			if ok != item.selected {
				t.Fatalf("assignment selected=%v want %v", ok, item.selected)
			}
			if ok {
				facts, actionsOK := out.Actions()
				f := out.Facts()
				if !actionsOK || f.Role != tc.role || f.RawStart != 31 || f.RawEnd != 31+n || (join.Stats().ActionDropped != 0) != item.overflow || (facts.Status()&ragel.Overflow != 0) != item.overflow {
					t.Fatalf("role=%v width=%d [%d,%d] actionOK=%v status=%v raw=%v stats=%+v", f.Role, n, f.RawStart, f.RawEnd, actionsOK, facts.Status(), f.Status, join.Stats())
				}
			}
		}
	}
}

func TestOverflowRetentionFacts(t *testing.T) {
	cases := []string{"", "product", "item__PrOtO__tail", "Reconstructor", "Construct", "hello world", "foo+bar"}
	for c := 0; c < 256; c++ {
		cases = append(cases, string([]byte{'A', byte(c), 'z'}))
	}
	for i, s := range cases {
		f := vecplan.Payload([]byte(s))
		// The reference uses ordinary string operations and never reads
		// the compiled word table, the byte mask or its projected decision.
		folded := strings.ToLower(s)
		want := strings.ContainsAny(s, "<>'\"\x60\x24{}();|/\\%") ||
			strings.Contains(folded, "__proto__") || strings.Contains(folded, "constructor")
		if vecplan.KeepOverflow(&f.Raw) != want {
			t.Fatalf("candidate %d disagrees with legacy spelling policy", i)
		}
	}
}
