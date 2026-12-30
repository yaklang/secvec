package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The internal HTTP model subscribes to value tokens through the list,
// even though no model consumer asks for raw ListValue classifiers.
func TestProjectionListSubscriptions(t *testing.T) {
	lookup := func(sources []ragel.FlowSource) *ragel.ListProgram {
		for _, s := range sources {
			if s.Kind != plans.FlowRequest {
				continue
			}
			for _, p := range s.Bindings {
				if p.Part == plans.FlowCookieName && p.List != nil {
					return p.List
				}
			}
		}
		t.Fatal("no linked list")
		return nil
	}
	full, model := lookup(plans.Sources()), lookup(plans.ProjectionSources())
	exact, detailed := 0, 0
	for _, input := range []string{
		"a={}; b=[]; a=*; c=; fragment; d=two words; e=123; f=foo; g=bar",
		"a={}; a={}x; a={}  ; a=\"[]\"; a=\"; bare; ={}; +; end",
		"q=%7B%22title%22%3A1%7D; r=+; s=" + strings.Repeat("X", 2049) + "; t=[]",
		strings.Repeat("key=; ", 70) + "a={}; fragment",
	} {
		raw := []byte(input)
		a, b := full.Read(raw), model.Read(raw)
		var n1, n2 ragel.ListNames
		for i := 0; ; i++ {
			var x, y ragel.ListEvent
			ok := a.Next(&x, &n1, false)
			if ok != b.Next(&y, &n2, false) {
				t.Fatalf("entry %d: field count", i)
			}
			if !ok {
				break
			}
			if x.Value.Known {
				detailed++
			}
			if x.ValueID != 0 {
				exact++
			}
			x.Value = ragel.ListValue{}
			x.AssignmentDepth = 0
			// ExtraForms is emitted only by WithObjectForms on a
			// complete encoded object. Its absence must stay explicit.
			if y.ExtraKnown || y.ExtraForms != 0 {
				t.Fatalf("entry %d: unexpected object classifier subscription", i)
			}
			x.ExtraForms, x.ExtraKnown = 0, false
			if x != y {
				t.Fatalf("entry %d: dictionary, identity, status or fragment evidence changed", i)
			}
		}
	}
	if exact < 3 || detailed == 0 {
		t.Fatal("missing exact hits or public classifier evidence", exact, detailed)
	}
}
