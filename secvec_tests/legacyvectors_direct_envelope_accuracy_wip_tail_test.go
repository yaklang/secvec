//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"reflect"
	"testing"
)

func TestDirectEnvelopeControls(t *testing.T) {
	for _, row := range []struct {
		name string
		plan *ragel.MachinePlan
		wire string
		role ragel.Role
	}{
		{"text", plans.Request(), oldFlow(t, "text").req, plans.Body},
		{"form", plans.Request(), oldFlow(t, "numeric_fields").req, plans.FormValue},
		{"reply", plans.Response(), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nHello", plans.Body},
	} {
		t.Run(row.name, func(t *testing.T) {
			var c ragel.MachineCursor
			bare := readDirect(t, &c, row.plan, row.wire, "", messageBase, 0, nil)
			got := readDirect(t, &c, row.plan, row.wire, "", messageBase, 1, observeBody)
			if len(got.envelopes) != 0 || !reflect.DeepEqual(bare, got) || got.status != 0 {
				t.Fatal("observer changed a nonstructured message")
			}
			hits := 0
			for _, f := range got.regular {
				if f.Role != row.role {
					continue
				}
				hits++
				tc, j := oldFlow(t, "text"), 0
				if row.role == plans.FormValue {
					tc, j = oldFlow(t, "numeric_fields"), 4
				}
				v := tc.fields[j]
				if f.RawEnd != messageBase+len(row.wire) || f.RawStart != f.RawEnd-len(v.value) {
					t.Fatal("control body moved")
				}
				p := projectionOf(t, &f.FieldFacts, ragel.RawView, v.value)
				directMask(t, p, len(v.value))
				directValues(t, p, v.slot, spellings[slotRef{tc.name, j}].raw)
			}
			if hits != 1 {
				t.Fatalf("got %d main fields for role %d", hits, row.role)
			}
		})
	}
}
