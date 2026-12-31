package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func TestNumericSQLWitnessGuards(t *testing.T) {
	const input = "29 OR 733=9"
	// Every veto sees a fresh, complete committed interval. For the
	// incomplete case the declared occurrence no longer covers its facts.
	for _, tc := range []struct {
		name  string
		setup func(*contractInterval, *PayloadDetection)
	}{
		{"allowlist", func(_ *contractInterval, r *PayloadDetection) { r.Prediction.AllowlistVetoed = true }},
		{"code fence", func(p *contractInterval, _ *PayloadDetection) { p.z.seed.sum.inCodeFence = true }},
		{"serialization", func(p *contractInterval, _ *PayloadDetection) { p.z.seed.sum.benignSerialized = true }},
		{"source code", func(p *contractInterval, _ *PayloadDetection) { p.vector[Dim2xSuppressSourceCode] = 1 }},
		{"short span", func(p *contractInterval, _ *PayloadDetection) { p.event.Span.End-- }},
	} {
		contractBehavior(t, []byte(input), func(s *contractInterval) {
			var prior PayloadDetection
			tc.setup(s, &prior)
			r := s.candidate(prior)
			if r.Alert || r.Evidence.Localized {
				t.Errorf("%s replaced an exception, document or incomplete span: %+v", tc.name, r.Evidence)
			}
		})
	}
	contractBehavior(t, []byte(input), func(s *contractInterval) {
		r := s.candidate(PayloadDetection{})
		if !r.Alert || !r.Evidence.Localized || r.Source != PayloadFromBehavior || r.Family != ClassSQLi ||
			r.Evidence.ByteStart < 0 || r.Evidence.ByteEnd <= r.Evidence.ByteStart || r.Evidence.ByteEnd > len(input) {
			t.Errorf("missing numeric witness %+v", r.Evidence)
		}
	})
}

func TestScalarSQLTokenGaps(t *testing.T) {
	var session FieldSession
	expressions := vecplan.SQLExpressions()
	for _, gap := range []string{" ", "\t", " /* note */ ", "/**/", "/**/\t/**/"} {
		for _, n := range []string{"3", "47", "12005"} {
			ordered := strings.Join([]string{n, "OrDeR", "BY", "3", "desc, 2 ASC"}, gap)
			if !expressions.MatchOrdinalView([]byte(ordered)) {
				t.Errorf("missed complete ordering %q", ordered)
			}
			if err := session.Reset(plans.FlowPayload, 0, func(FieldResult) {}); err != nil {
				t.Fatal(err)
			}
			delivered := 0
			if err := session.ObserveActions(func(f FieldActionFacts) {
				delivered++
				matched, known := f.Actions.Flag(ragel.TrackRaw, "numeric_ordinals")
				if !known || !matched || f.Actions.Status() != 0 || f.Start != 0 || f.End != len(ordered) {
					t.Errorf("raw numeric scan missed %q, known=%t status=%v span=[%d,%d)", ordered, known, f.Actions.Status(), f.Start, f.End)
				}
			}); err != nil {
				t.Fatal(err)
			}
			// Split inside a gap to cover the pending comment/space state.
			cut := len(n) + (len(gap)+1)/2
			if used, err := session.Feed([]byte(ordered[:cut]), false); err != nil || used != cut || delivered != 0 {
				t.Fatal(used, err, delivered)
			}
			if used, err := session.Feed([]byte(ordered[cut:]), true); err != nil || used != len(ordered)-cut || delivered != 1 {
				t.Fatal(used, err, delivered)
			}
			if flow := session.Coverage().Flow; flow.ActionStarts != 1 || flow.ActionBytes != len(ordered) || flow.ActionDropped != 0 {
				t.Fatalf("incomplete or repeated ordinal actions: %+v", flow)
			}
			if !expressions.MatchNumericView([]byte(n + gap + "AND" + gap + "12=13")) {
				t.Errorf("missed numeric comparison with %q", gap)
			}
		}
	}
	for _, v := range []string{"12 /* note */ 5", "12 /* unclosed AND 4=5", "12 and 13", "12 order by score",
		"12 order by 3 descending", "12 order by 0 desc", "12 order by 4,", "12 order by 2 desc notes", "12 or/**/der by 2"} {
		if expressions.MatchOrdinalView([]byte(v)) || expressions.MatchNumericView([]byte(v)) {
			t.Errorf("incomplete or non-SQL data matched %q", v)
		}
	}
}
