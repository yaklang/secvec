//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/secvec/plans"
)

// Observe a committed column, discard the wire slice, and reuse the
// cursor before deciding which tracks the pooled model may consume.
func TestReviewSignalsSurviveReuse(t *testing.T) {
	var s FieldSession
	for _, step := range []int{1, 3, 4096} {
		var frozen []valueObservations
		for _, field := range []string{"onload=done", "next=//other.example", "label=complete", "onload%3Ddone", "shirt"} {
			req := []byte("GET / HTTP/1.1\r\nHost: example.test\r\nCookie: shop=" + field + "\r\n\r\n")
			if e := s.ResetHTTP(plans.FlowRequest, 0, func(FieldResult) {}); e != nil {
				t.Fatal(e)
			}
			if e := s.ObserveActions(func(f FieldActionFacts) {
				if f.Identity.Part != plans.FlowCookieValue {
					return
				}
				var o valueObservations
				if !f.HasOriginal {
					t.Fatal("no original spelling")
				}
				act := f.Original
				if st := act.Statistics(); st.BytesTotal != len(field) {
					t.Fatalf("spelling width=%d wire=%d", st.BytesTotal, len(field))
				}
				o.capture(act, true)
				frozen = append(frozen, o)
			}); e != nil {
				t.Fatal(e)
			}
			for len(req) > 0 {
				n := min(step, len(req))
				used, e := s.Feed(req[:n], n == len(req))
				if used != n || e != nil {
					t.Fatal(used, e)
				}
				clear(req[:used])
				req = req[used:]
			}
		}
		if len(frozen) != 5 {
			t.Fatalf("receipt count %d", len(frozen))
		}
		for i := len(frozen) - 1; i >= 0; i-- {
			for _, decoded := range []bool{false, true} {
				var dst httpValueSlot
				dst.vector[DimPrimXSSEventProto], dst.vector[Dim2xSubOpenRedirect] = 1, 1
				if decoded {
					dst.vector[DimValueDecoded] = 1
				}
				frozen[i].apply(&dst, LocCookie, &httpFieldMeta{component: httpValueOnly}, &PVec2x{})
				want := i == 0 || decoded && i == 3
				if dst.eventAttr != want || dst.redirect != (i == 1) {
					t.Errorf("step=%d ordinal=%d decoded=%v event=%v redirect=%v", step, i, decoded, dst.eventAttr, dst.redirect)
				}
			}
		}
	}
}
