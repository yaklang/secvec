//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestCommittedLanguageSpellingAndLifetime(t *testing.T) {
	const req = "GET /?amount=42%27+OR+6%2B5%3D11--&label=alpha%2Bbeta&tail=7%2&next=blue HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
	const first = "42%27+OR+6%2B5%3D11"
	var s FieldSession
	var saved []ColumnSemantics
	for _, ptr := range []bool{false, true} {
		for _, observe := range []bool{false, true} {
			for cut := 0; cut <= len(req); cut++ {
				var seen []ColumnSemantics
				accept := func(r *FieldResult) {
					if r.Identity.Part == plans.FlowQueryValue {
						seen = append(seen, r.Signals.Syntax)
					} else if r.Signals.Syntax.Delivery.Committed {
						t.Fatal("subscription leaked to a different role")
					}
				}
				var err error
				if ptr {
					err = s.resetHTTPPtr(plans.FlowRequest, 17, accept)
				} else {
					err = s.ResetHTTP(plans.FlowRequest, 17, func(r FieldResult) { accept(&r) })
				}
				if err != nil {
					t.Fatal(err)
				}
				if observe {
					if e := s.ObserveActions(func(FieldActionFacts) {}); e != nil {
						t.Fatal(e)
					}
				}
				b := []byte(req)
				if n, e := s.Feed(b[:cut], false); e != nil || n != cut {
					t.Fatalf("prefix %d %v", n, e)
				}
				clear(b[:cut])
				if n, e := s.Feed(b[cut:], true); e != nil || n != len(b)-cut {
					t.Fatalf("suffix %d %v", n, e)
				}
				clear(b)
				if len(seen) != 4 {
					t.Fatalf("got %d value columns", len(seen))
				}
				if saved == nil {
					saved = seen
				} else if !reflect.DeepEqual(saved, seen) {
					t.Fatalf("changed after commit or reuse (ptr=%v, observe=%v, cut=%d) %+v vs %+v", ptr, observe, cut, saved, seen)
				}
			}
		}
	}
	a := saved[0].Assessment()
	if !a.Available || a.Family != ClassSQLi || a.RawStart != 0 || a.RawEnd != uint32(len(first)) || !a.Decoded {
		t.Fatalf("escaped column %+v %+v", a, saved[0])
	}
	d := saved[0].Delivery
	if !d.Committed || d.Status != 0 || d.Work.Primary != uint32(len("42'+OR+6+5=11--")) || d.Work.Inherited != 3 || d.Work.Inherited+d.Work.Alternate != d.Work.Primary || uint32(d.Reduced) != d.Work.Primary {
		t.Fatalf("unshared column %+v", d)
	}
	if d := saved[1].Delivery; !d.Committed || d.Status != 0 || d.Work.Alternate != 0 || d.Work.Primary != 10 {
		t.Fatalf("escaped plus substituted %+v", d)
	}
	if !saved[2].Delivery.Committed || saved[2].Delivery.Status&ragel.Invalid == 0 || saved[2].Assessment().Available {
		t.Fatalf("partial transform promoted %+v", saved[2])
	}
	if a := saved[3]; a.Delivery.Status != 0 || a.Delivery.Work.Primary != 4 || a.Assessment().Available || a.Delivery.Work.Alternate != 0 {
		t.Fatalf("stale column %+v", a)
	}
}

func TestCommittedLanguageBudgetIsIndependent(t *testing.T) {
	for _, source := range []HTTPAlertSource{"", HTTPAlertMorpheme, HTTPAlertValue, HTTPAlertConfirmation, HTTPAlertBehavior} {
		c := httpContextState{islandOverflow: true}
		r := HTTPDetection{}
		r.Alert = source != ""
		r.Attribution.Source = source
		c.finishIslands(&r.HTTPFilterResult, nil)
		var s HTTPShadowDecision
		s.coverage(&r, HTTPInputComplete)
		want := source == HTTPAlertValue || source == HTTPAlertBehavior || source == HTTPAlertConfirmation
		if !r.Incomplete || r.Alert != want || r.Review == want || s.Status&HTTPStatusIncomplete == 0 || s.Reasons&HTTPUnclearCoverage == 0 || s.WouldBlock() {
			t.Errorf("source %s alert=%v review=%v incomplete=%v shadow=%+v", source, r.Alert, r.Review, r.Incomplete, s)
		}
	}
}
