//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"

	"testing"
)

func TestFieldSessionSyntaxViews(t *testing.T) {
	var s sv.FieldSession
	var fields []sv.FieldResult
	if err := s.Reset(plans.FlowQuery, 18, func(r sv.FieldResult) { fields = append(fields, r) }); err != nil {
		t.Fatal(err)
	}
	input := []byte("x=axios%28url%29&y=z(2)&z=5%3D5")
	if n, err := s.Feed(input, true); err != nil || n != len(input) || len(fields) != 6 {
		t.Fatal(n, err, len(fields))
	}
	clear(input)
	if !s.Coverage().TransportComplete() {
		t.Fatal("framing", s.Coverage())
	}
	a, ok := fields[1].Syntax(ragel.PercentView)
	if !ok || !a.Has(vecplan.NetworkCall) || !a.Has(vecplan.Call) || a.Labels&vecplan.Network == 0 {
		t.Fatal("missing derived invocation", ok, a)
	}
	raw, ok := fields[1].Syntax(ragel.RawView)
	if !ok || raw.Has(vecplan.NetworkCall) {
		t.Fatal("derived call leaked onto raw")
	}
	if _, ok := fields[1].Syntax(ragel.JSONView); ok {
		t.Fatal("claimed an unavailable view")
	}
	plain, ok := fields[3].Syntax(ragel.RawView)
	if !ok || plain.Has(vecplan.NetworkCall) || !plain.Has(vecplan.Call) {
		t.Fatal("cross-field labels", plain)
	}
	n, ok := fields[5].Syntax(ragel.PercentView)
	if !ok || n.Expression.True != 1 || n.Expression.False != 0 {
		t.Fatal("missing comparison", n)
	}
}
