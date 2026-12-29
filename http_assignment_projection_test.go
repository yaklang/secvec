package secvec

import (
	"testing"

	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func TestAssignmentPlanCompiles(t *testing.T) {
	p, err := assignmentPlans()
	if err != nil || p[0] == nil || p[1] == nil {
		t.Fatal(err)
	}
	a, _ := standaloneActions()
	if _, err := plans.Assignment(plans.FlowCookie, a.plan); err == nil {
		t.Fatal("accepted a non-assignment flow")
	}
	var x assignmentPool
	if x.record(0, false, 0, 0) {
		t.Fatal("no evidence")
	}
	x.unavailable = true
	x.reset()
	if x.unavailable {
		t.Fatal("stale transaction status")
	}
}

func TestOverflowRetentionFacts(t *testing.T) {
	cases := []string{"", "product", "item__PrOtO__tail", "Reconstructor", "Construct", "hello world", "foo+bar"}
	for c := 0; c < 256; c++ {
		cases = append(cases, string([]byte{'A', byte(c), 'z'}))
	}
	for i, s := range cases {
		f := vecplan.Payload([]byte(s))
		if vecplan.KeepOverflow(&f.Raw) != hasSuspiciousOverflowBytes([]byte(s)) {
			t.Fatalf("candidate %d disagrees with legacy spelling policy", i)
		}
	}
}
