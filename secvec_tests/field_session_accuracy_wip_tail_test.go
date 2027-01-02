//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"testing"
)

func TestFieldSessionRecovery(t *testing.T) {
	var session sv.FieldSession
	var got []sv.FieldResult
	emit := func(r sv.FieldResult) { got = append(got, r) }
	if session.Reset(plans.FlowRequest, 0, nil) == nil {
		t.Fatal("nil listener accepted")
	}
	for k, src := range []string{"x=%2&x=17", "x=8"} {
		got = got[:0]
		if err := session.Reset(plans.FlowQuery, 10, emit); err != nil {
			t.Fatal(err)
		}
		if _, err := session.Feed([]byte(src), true); err != nil {
			t.Fatal(err)
		}
		c := session.Coverage()
		if k == 0 {
			if len(got) != 4 || got[1].State != sv.FieldIncomplete || c.Status&ragel.Invalid == 0 || !c.Incomplete() {
				t.Fatal("invalid spelling appeared complete", c)
			}
			if _, ok := got[1].Vector(); ok {
				t.Fatal("accepted an interrupted value")
			}
		} else if len(got) != 2 || c.Status != 0 || c.Incomplete() {
			t.Fatal("contaminated next message", c)
		}
		if _, ok := got[len(got)-1].Vector(); !ok {
			t.Fatal("discarded next scalar")
		}
	}
}
