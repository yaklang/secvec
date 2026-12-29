package secvec_tests

import (
	"bytes"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// The actual model session must request bounded products while the field
// is open, including after a workspace previously held a different shape.
func TestPayloadColumnSchedule(t *testing.T) {
	many := bytes.Repeat([]byte("the quick brown fox likes tea for lunch. "), 70)
	many = append(many, []byte("\n\n")...)
	many = append(many, bytes.Repeat([]byte("lavender and lime tea. "), 122)...)
	var s sv.FieldSession
	for _, stride := range []int{1, 63, 2048, 8192} {
		for _, input := range [][]byte{many, []byte("202637"), many, []byte("green tea")} {
			got := 0
			var v sv.PVec2x
			if err := s.Reset(plans.FlowPayload, 17, func(r sv.FieldResult) {
				got++
				if r.State != sv.FieldReady || r.Facts.RawStart != 17 || r.Facts.RawEnd != 17+len(input) {
					t.Fatalf("bad result state %v bounds %d..%d", r.State, r.Facts.RawStart, r.Facts.RawEnd)
				}
				var ok bool
				v, ok = r.Vector()
				if !ok {
					t.Fatal("missing vector")
				}
			}); err != nil {
				t.Fatal(err)
			}
			for pos := 0; pos < len(input); pos += stride {
				limit := min(pos+stride, len(input))
				chunk := bytes.Clone(input[pos:limit])
				if n, err := s.Feed(chunk, limit == len(input)); err != nil || n != len(chunk) {
					t.Fatal(n, err)
				}
				clear(chunk)
			}
			q := s.Coverage().Flow
			if got != 1 || q.Columns != 1 || q.FieldBytes != len(input) || q.ActionDropped != 0 {
				t.Fatalf("deliveries=%d work=%+v", got, q)
			}
			if len(input) == len(many) {
				if q.IntervalStarts < 2 || q.IntervalBytes != len(input) || q.PrefixDeliveries == 0 || q.ActionStarts != 0 || q.ActionBytes != 0 || q.SourceStarts != 0 {
					t.Fatalf("whole-column work was not pruned: %+v", q)
				}
			} else if q.IntervalStarts != 0 || q.LocalStarts != 0 || q.WindowDeliveries != 0 || q.PrefixDeliveries != 0 || q.ActionStarts != 1 || q.ActionBytes != len(input) {
				t.Fatalf("unexpected activation: %+v", q)
			}
			want := sv.EmbedPayload2x(input)
			requireModelBits(t, v[:], want[:])
		}
	}
}
