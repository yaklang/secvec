//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// The same plan and workspace process successive roles. Replay the
// snapshots only after destroying the inputs and committing other fields.
func TestFieldVariantSubscriptions(t *testing.T) {
	views := plans.ParameterViews()
	esc, err := ragel.CompileEscapePlan(ragel.EscapeOptions{Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		t.Fatal(err)
	}
	terms := vecplan.ScalarSignals()
	var widths [ragel.MaxFieldRoles]int
	widths[3] = 64
	p := terms.CompileVariants(views.FormKeepNUL, views.LiteralKeepNUL, esc, 1<<1, 1<<2, widths)
	b := ragel.NewBuilder()
	if err = b.ObserveJSONMasks(8192, terms.Base); err != nil {
		t.Fatal(err)
	}
	if err = b.ObservePercentMasks(views.FormUTF8, vecplan.FieldTransportLimit, terms.Base); err != nil {
		t.Fatal(err)
	}
	if err = terms.DeclareRecord(b, views.FormKeepNUL, 6144); err != nil {
		t.Fatal(err)
	}
	if err = b.ObserveVariants(p); err != nil {
		t.Fatal(err)
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	sc, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	type sample struct {
		role  ragel.FieldRole
		s     string
		first bool
	}
	cases := []sample{
		{1, "%2520{{9+2}}", false},
		{2, "%2520{{9+2}}", true},
		{2, "%0+%20{{10+1}}", false},
		{2, "%00%2520{{10+1}}", true},
		{2, "%00%2520{{10+1}}\\x41", true},
		{2, "%2520{{x}}{{1+2}}", false},
		{2, "%2520{{9+2", false},
		{0, "1+1", false},
		{3, strings.Repeat("x", 51) + "%2520{{10+3}}", true},
		{3, strings.Repeat("x", 52) + "%2520{{10+3}}", false},
		{0, "%2520{{10+3}}", true},
		{0, "plain", false},
	}
	snapshots := make([]ragel.VariantFacts, len(cases))
	count := 0
	var expired ragel.RegionOutput
	err = sc.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 65536}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
		i := o.Index()
		q := cases[i]
		count++
		expired = o
		form := q.role == 1
		saved, ok := p.Projection(o, ragel.TrackRaw, form)
		want := q.role != 3 || len(q.s) <= 64
		if ok != want {
			t.Fatalf("slot %d readiness %v", i, ok)
		}
		if q.role == 1 || q.role == 2 {
			if _, other := p.Projection(o, ragel.TrackRaw, !form); other {
				t.Fatalf("slot %d unsubscribed spelling", i)
			}
		}
		snapshots[i] = saved
	})
	if err != nil {
		t.Fatal(err)
	}
	data := make([][]byte, len(cases))
	for i, q := range cases {
		data[i] = []byte(q.s)
		sc.SetNextFieldRole(q.role)
		if _, err = sc.Push(i, data[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = sc.Finish(); err != nil || count != len(cases) {
		t.Fatal(err, count)
	}
	if _, ok := p.Projection(expired, ragel.TrackRaw, false); ok {
		t.Fatal("expired subscriber")
	}
	for _, x := range data {
		clear(x)
	}
	for i := len(cases) - 1; i >= 0; i-- {
		got := projector.ProjectTransport(&snapshots[i], projector.TransportSelection{IncludeBase: true, StripNUL: true, Transfer: true, Unescape: true})
		if got.HasPeeledBracedArith != cases[i].first {
			t.Errorf("slot %d got %+v", i, got)
		}
	}
}
