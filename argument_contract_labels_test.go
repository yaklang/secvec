//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Independent grammar subscription. The FieldSession checks in this file
// exercise the protocol source; the grammar must agree on the wire span.
func argumentLabelReader(t testing.TB, encoding ragel.FieldEncoding) func([]byte, int) argumentLabelObservation {
	t.Helper()
	plan, err := vecplan.ArgumentOperands(ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, Field: encoding}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := plan.NewReader()
	if err != nil {
		t.Fatal(err)
	}
	return func(input []byte, cut int) argumentLabelObservation {
		r.Reset()
		r.Push(input[:cut])
		r.Push(input[cut:])
		s := r.Finish()
		return projectArgumentLabels(&s, len(input))
	}
}

func argumentQueryValue(t testing.TB, s *FieldSession, raw []byte, cut int) (value FieldResult) {
	t.Helper()
	deliveries := 0
	if err := s.Reset(plans.FlowQuery, 0, func(r FieldResult) {
		if r.Identity.Part == plans.FlowQueryValue {
			deliveries++
			value = r
		}
	}); err != nil {
		t.Fatal(err)
	}
	for i, b := range [][]byte{[]byte("v="), raw[:cut], raw[cut:]} {
		n, err := s.Feed(b, i == 2)
		if n != len(b) || err != nil {
			t.Fatalf("cut %d: %d/%d err=%v", cut, n, len(b), err)
		}
	}
	if deliveries != 1 || !s.Coverage().Done || value.Facts.RawStart != 2 || value.Facts.RawEnd != 2+len(raw) || value.TextWork.Fields != 1 || value.TextWork.RawBytes != len(raw) {
		t.Fatalf("query cut %d delivered=%d span=[%d,%d) input=%d work=%+v", cut, deliveries, value.Facts.RawStart, value.Facts.RawEnd, len(raw), value.TextWork)
	}
	return
}
