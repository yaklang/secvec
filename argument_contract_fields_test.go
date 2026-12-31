//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// A complete standalone occurrence, with no retained input. Tests can
// also use the session for a new occurrence before reading the first.
func argumentContractField(t testing.TB, session *FieldSession, raw []byte, cut int) (result FieldResult) {
	t.Helper()
	return argumentContractStream(t, session, raw, cut, compiledFieldPlan)
}

func argumentContractStream(t testing.TB, session *FieldSession, raw []byte, cut int, plan func() (*ragel.FlowPlan, error)) (result FieldResult) {
	t.Helper()
	delivered := 0
	if err := session.session.bind(plan, plans.FlowPayload, 0, nil, func(r FieldResult) {
		delivered++
		result = r
	}); err != nil {
		t.Fatal(err)
	}
	for i, part := range [][]byte{raw[:cut], raw[cut:]} {
		n, err := session.Feed(part, i == 1)
		if err != nil || n != len(part) {
			t.Fatalf("cut %d consumed %d/%d err=%v", cut, n, len(part), err)
		}
	}
	if c := session.Coverage(); !c.Done || delivered != 1 || result.Identity.Input != plans.FlowPayload ||
		result.Facts.RawStart != 0 || result.Facts.RawEnd != len(raw) {
		t.Fatalf("cut %d delivered %d fields, complete=%t span=[%d,%d), want [0,%d)", cut, delivered, c.Done, result.Facts.RawStart, result.Facts.RawEnd, len(raw))
	}
	return
}
