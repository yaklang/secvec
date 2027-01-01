//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"testing"
)

func TestFrozenHTTPProjection(t *testing.T) {
	var cursor ragel.MachineCursor
	var raw, decoded projectionStats
	for i := range flows {
		tc := &flows[i]
		slots := comparableSlots[tc.name]
		if len(slots) == 0 {
			continue
		}
		var fields []ragel.MachineField
		if err := cursor.Reset(plans.Request(), 0, func(f ragel.MachineField) {
			fields = append(fields, f)
		}); err != nil {
			t.Fatal(err)
		}
		buf := []byte(tc.req)
		if _, err := cursor.Feed(buf, true); err != nil {
			t.Fatal(err)
		}
		clear(buf)
		for _, j := range slots {
			t.Run(fmt.Sprintf("%s/slot_%d", tc.name, j), func(t *testing.T) {
				slot := &tc.fields[j]
				span := origins[tc.name][j]
				role := plans.QueryValue
				switch slot.loc {
				case sv.LocCookie:
					role = plans.CookieValue
				case sv.LocBody:
					role = plans.Body
					if tc.name == "numeric_fields" {
						role = plans.FormValue
					}
				}
				var f *ragel.FieldFacts
				for k := range fields {
					at := &fields[k]
					if at.Role == role && at.RawStart == span.start {
						if f != nil {
							t.Fatal("duplicate field")
						}
						f = &at.FieldFacts
					}
				}
				if f == nil || f.RawEnd != span.end || f.Raw.Bytes != len(slot.value) {
					t.Fatalf("missing field role %d at [%d,%d)", role, span.start, span.end)
				}
				project := func(view ragel.GrammarView) projector.Projection {
					t.Helper()
					p, ok := projector.Project(*f, view)
					status := f.Raw.Status
					if view != ragel.RawView {
						status = f.Derived.Status
					}
					if !ok || p.Status != status || p.Role != role || p.View != view || p.RawStart != span.start || p.RawEnd != span.end {
						t.Fatalf("lost source for view %d at [%d,%d)", view, span.start, span.end)
					}
					return p
				}
				var standalone sv.PVec2x
				copy(standalone[:88], slot.slot[:88])
				v := spellings[slotRef{tc.name, j}]
				p := project(ragel.RawView)
				raw.check(t, &p, len(slot.value), standalone, v.raw)
				if v.invalid {
					if _, ok := projector.Project(*f, ragel.PercentView); ok || f.Derived.Transform == 0 {
						t.Error("broken escape supplied a decoded value")
					}
				} else if v.width != 0 {
					p = project(ragel.PercentView)
					if f.Derived.Bytes != v.width {
						t.Fatalf("decoded width %d want %d", f.Derived.Bytes, v.width)
					}
					decoded.check(t, &p, v.width, v.derived, v.decoded)
				}
			})
		}
	}
	raw.report(t, "HTTP raw")
	decoded.report(t, "HTTP decoded")
}
