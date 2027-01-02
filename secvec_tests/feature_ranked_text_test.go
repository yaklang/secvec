package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Differentially check the entire delivery. The only legal difference is
// absence of the two unrequested terminal tuples. This also checks delayed
// decoding, preserved Key evidence and the first raw/derived fork.
func TestRankedFieldSubscriptions(t *testing.T) {
	q, qr := plans.Query(), plans.RankedQuery()
	f, fr := plans.FormData(), plans.RankedFormData()
	c, cr := plans.CookieText(), plans.RankedCookieText()
	for _, binding := range []struct {
		name      string
		all, rank *ragel.GrammarPlan
		role      ragel.Role
		value     bool
	}{
		{"query-key", q.Plan, qr.Plan, q.Key, false}, {"query-value", q.Plan, qr.Plan, q.Value, true},
		{"form-key", f.Plan, fr.Plan, f.Key, false}, {"form-value", f.Plan, fr.Plan, f.Value, true},
		{"cookie-key", c.Key.Plan, cr.Key.Plan, c.Key.Role, false}, {"cookie-value", c.Value.Plan, cr.Value.Plan, c.Value.Role, true},
	} {
		t.Run(binding.name, func(t *testing.T) {
			var all, rank ragel.GrammarStream
			var a, b []ragel.GrammarEvent
			all.Reset(binding.all, func(e ragel.GrammarEvent) { a = append(a, e) })
			rank.Reset(binding.rank, func(e ragel.GrammarEvent) { b = append(b, e) })
			var forms uint64
			for i, x := range []string{"", "a", "test", "22.123", "word pair", "x+z", "abc%20def", "f(x)", "f(x", "fetch(fetch(x))", "x%20", "a+", "a%", "bad%zz", "text%2Bmore", "word pair!", "XYZ", "two++words", "word%20%20pair", "one(two(thr))", "价格", "3+5=8", "3%2B5=8", "'fetch(a)'", "abc%2", "one  two", "1aaa", "a%20b%20c", strings.Repeat("abc", 1000) + " +", "f(word)"} {
				input := []byte(x)
				for cut := 0; cut <= len(input); cut++ {
					if len(input) > 100 && cut > 3 && cut < len(input)-3 {
						continue
					}
					a, b = a[:0], b[:0]
					observe := func(s *ragel.GrammarStream) ragel.FieldFacts {
						if err := s.Begin(binding.role, i*4096); err != nil {
							t.Fatal(err)
						}
						for _, piece := range [][]byte{input[:cut], nil, input[cut:]} {
							if err := s.Feed(piece); err != nil {
								t.Fatal(err)
							}
						}
						v, err := s.End()
						if err != nil {
							t.Fatal(err)
						}
						return v
					}
					want, got := observe(&all), observe(&rank)
					if !want.Raw.HasTerminal {
						t.Fatal("lost full subscription")
					}
					relevant := want.Raw.Terminal.Forms & vecplan.RankedTextForms
					if relevant == 0 || !binding.value {
						want.Raw.Terminal, want.Raw.HasTerminal = ragel.TerminalFacts{}, false
						want.Derived.Terminal, want.Derived.HasTerminal = ragel.TerminalFacts{}, false
					} else {
						forms |= relevant
					}
					if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(a, b) || all.Stats() != rank.Stats() {
						t.Fatalf("case %d at split %d changed committed evidence", i, cut)
					}
				}
			}
			if binding.value && forms != vecplan.RankedTextForms {
				t.Fatalf("did not exercise forms %x", vecplan.RankedTextForms&^forms)
			}
		})
	}
}
