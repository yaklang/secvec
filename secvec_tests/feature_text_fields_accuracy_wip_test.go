//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"strings"
	"testing"
)

func TestTextFieldScope(t *testing.T) {
	for _, part := range []ragel.FlowPart{ragel.FlowContent, plans.FlowHeaderValue, plans.FlowAttributeName, plans.FlowOpaque, 255} {
		if _, err := sv.CompileTextFields(part); err == nil {
			t.Fatal("invalid role", part)
		}
	}
	p, err := sv.CompileTextFields(plans.FlowQueryValue, plans.FlowQueryValue)
	if err != nil {
		t.Fatal(err)
	}
	var session sv.FieldSession
	var prior sv.FieldActionFacts
	var snapshots []sv.PayloadObservation
	var rows []sv.FieldResult
	init := func() {
		if err := session.ResetTextFacts(p, plans.FlowQuery, 11, func(f sv.FieldResult) { rows = append(rows, f) }); err != nil {
			t.Fatal(err)
		}
		if err := session.ObserveActions(func(f sv.FieldActionFacts) {
			if f.Identity.Part != plans.FlowQueryValue {
				t.Fatal("unexpected plan", f.Identity)
			}
			prior = f
			var s sv.PayloadObservation
			ok := s.Capture(f)
			if ok != (f.State == sv.FieldReady) {
				t.Fatal("capture not tied to readiness", f.State)
			}
			if ok {
				a, b, valid := f.ActionRawSpan(1, 2)
				if !valid || a != f.Start+1 || b != f.Start+4 {
					t.Fatal("raw span", a, b, f.Start, f.End)
				}
				snapshots = append(snapshots, s)
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{"a=r%65d&b=&c=g%6Fld", "a=%4&b&c=g%6Fld", "d=r%65d"} {
		rows, snapshots = rows[:0], snapshots[:0]
		init()
		b := []byte(query)
		n, err := session.Feed(b, true)
		clear(b)
		cov := session.Coverage()
		if n != len(b) || err != nil || !cov.Done {
			t.Fatal(n, err, cov)
		}
		var copy sv.PayloadObservation
		if copy.Capture(prior) {
			t.Fatal("expired observation still usable")
		}
		if _, _, valid := prior.ActionRawSpan(1, 2); valid {
			t.Fatal("expired coordinates")
		}
		if query[0] == 'd' {
			if len(snapshots) != 1 || cov.Status != 0 || cov.Flow.ActionStarts != 1 || cov.Flow.ActionBytes != 3 {
				t.Fatal("stale computation", cov)
			}
		} else if strings.Contains(query, "%4") {
			if len(snapshots) != 1 || rows[1].State != sv.FieldIncomplete || cov.Status&ragel.Invalid == 0 {
				t.Fatal("invalid field published", cov)
			}
		} else if len(snapshots) != 2 || len(rows) != 6 || rows[3].State != sv.FieldEmpty || cov.Status != 0 || cov.Flow.ActionStarts != 2 || cov.Flow.ActionBytes != 7 {
			t.Fatal("empty handling", cov)
		}
	}
}
