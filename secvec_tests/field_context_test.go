package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

func TestTerminalReadoutAdmission(t *testing.T) {
	f, committed := fieldplan.Standalone().ProjectTerminal(ragel.FlowContent, []byte("2048"))
	if !committed {
		t.Fatal("missing independent terminal")
	}
	if v, ok := secvec.ProjectTerminal(f); !ok || v[secvec.DimNumericPurity] != 1 {
		t.Fatal("complete number not admitted")
	}
	statsOnly := f
	statsOnly.StatisticsOnly = true
	incomplete := f
	incomplete.Rollup.Complete = false
	for i, src := range []ragel.TerminalFacts{statsOnly, incomplete, {}} {
		if v, ok := secvec.ProjectTerminal(src); ok || v != (secvec.PVec2x{}) {
			t.Errorf("unsupported terminal %d published a vector", i)
		}
	}
}

func TestFieldContextOwnership(t *testing.T) {
	var session secvec.FieldSession
	emit := func(secvec.FieldResult) {}
	const base = 83
	const message = "n=1; n=2; key=ps%20aux"
	input := []byte(message)
	if err := session.Reset(plans.FlowCookie, base, emit); err != nil {
		t.Fatal(err)
	}
	for i := range input {
		n, err := session.Feed(input[i:i+1], i == len(input)-1)
		input[i] = 0
		if err != nil || n != 1 {
			t.Fatal("incomplete progress", i, n, err)
		}
	}
	before := session.Coverage()
	c := session.Context()
	if c.Cookies.Names != 3 || c.Cookies.Duplicates != 1 || c.ArgumentRole == 0 || c.Argument.View != ragel.PercentView ||
		c.Argument.Identity.Part != plans.FlowCookieValue || c.Argument.RawStart != base+len("n=1; n=2; key=") || c.Argument.RawEnd != base+len(message) {
		t.Fatalf("lost field or duplicate evidence %+v", c)
	}
	if after := session.Coverage(); after != before || session.Context() != c {
		t.Fatal("reading context advanced the cursor")
	}
	if err := session.Reset(plans.FlowResponse, 0, emit); err != nil {
		t.Fatal(err)
	}
	if session.Context() != (secvec.FieldContext{}) || c.Cookies.Duplicates != 1 {
		t.Fatal("evidence crossed a message boundary")
	}
}
