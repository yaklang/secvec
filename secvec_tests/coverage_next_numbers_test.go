//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Noncommutative examples distinguish the root's actual operands even
// when both children are expressions with the same number of leaves.
func TestNextCoverageOperandOrder(t *testing.T) {
	for _, tc := range []struct {
		name, left, op, right string
		num, den              int64
	}{
		{"left-associative", "31-8", "-", "5", 18, 1},
		{"right-group", "31", "-", "(8-5)", 28, 1},
		{"two-groups", "(7+8)", "/", "(6-2)", 15, 4},
		{"reversed-groups", "(6-2)", "/", "(7+8)", 4, 15},
		{"precedence-left", "7*3", "-", "8/2", 17, 1},
		{"precedence-right", "8/2", "-", "7*3", -17, 1},
		{"decimal", "0.125", "/", "(1.25-0.75)", 1, 4},
		{"exponent", "2.5e-1", "-", "0.25", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := tc.left + tc.op + tc.right
			value := ragel.Constant{Numerator: tc.num, Denominator: tc.den}
			o := observe(t, vecplan.AnyText(), text, ragel.TreeOutput, true)
			x := o.facts.Raw.Expr
			if x.State != ragel.Committed || x.Status != 0 || x.Last != value || x.Assignments != 0 || x.True+x.False+x.Unknown != 0 {
				t.Errorf("ordered arithmetic reduced to %+v, want %+v", x.Last, value)
			}
			if len(o.events) == 0 {
				t.Fatal("missing expression tree")
			}
			root := o.events[len(o.events)-1]
			if root.Kind != ragel.GrammarArithmetic || root.Node != len(o.events) || root.Value != value ||
				root.Left <= 0 || root.Right <= 0 || root.Left >= root.Node || root.Right >= root.Node || root.Left == root.Right {
				t.Fatalf("binary expression lost one of its children at root %d", root.Node)
			}
			a, b := o.events[root.Left-1], o.events[root.Right-1]
			op := root.Operator
			if a.Start != 0 || a.End != len(tc.left) || b.Start != len(tc.left)+1 || b.End != len(text) ||
				op.Start != a.End || op.End != b.Start || a.RawStart != base || b.RawEnd != base+len(text) ||
				a.RawEnd != op.RawStart || b.RawStart != op.RawEnd || op.RawStart != base+len(tc.left) || op.RawEnd != op.RawStart+1 {
				t.Errorf("binary children do not own the left and right source intervals: [%d,%d) and [%d,%d)", a.Start, a.End, b.Start, b.End)
			}
			for _, child := range []ragel.GrammarEvent{a, b} {
				if child.Start < 0 || child.End <= child.Start || child.End > len(text) {
					t.Fatal("bad child range")
				}
				enclosed := text[child.Start] == '(' && text[child.End-1] == ')'
				if (child.Kind == ragel.GrammarGrouped) != enclosed {
					t.Errorf("group reference detached at node %d", child.Node)
				}
			}
		})
	}
}

// The same workspace and tree array alternate output contracts. Do not
// infer the expected constant from the tree or use the preceding run as
// the source of truth. The per-cut control checks materialization only.
func TestNextCoverageReusedMaterialization(t *testing.T) {
	var stream ragel.GrammarStream
	var tree [48]ragel.GrammarEvent
	for _, tc := range []struct {
		name, text       string
		num, den         int64
		yes, no, unknown int
	}{
		{"true", "2.50*4>=10", 1, 1, 1, 0, 0},
		{"false", "2.50*4>10", 0, 1, 0, 1, 0},
		{"unknown", "unit*4>10", 0, 0, 0, 0, 1},
		{"zero-denominator", "7/(3-3)<12", 0, 0, 0, 0, 1},
		{"non-integer", "(8-3)/4", 5, 4, 0, 0, 0},
		{"after-unknown", "2.5e+1/5<=4", 0, 1, 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := observe(t, vecplan.AnyText(), tc.text, ragel.EvidenceOutput, false)
			for cut := 0; cut <= len(tc.text); cut++ {
				for _, mode := range []ragel.OutputMode{ragel.TreeOutput, ragel.SummaryOutput, ragel.EvidenceOutput, ragel.SummaryOutput} {
					var delivered []ragel.GrammarEvent
					var cb func(ragel.GrammarEvent)
					if mode == ragel.EvidenceOutput {
						cb = func(e ragel.GrammarEvent) { delivered = append(delivered, e) }
					}
					stream.Reset(vecplan.AnyText(), cb)
					if mode == ragel.TreeOutput {
						if err := stream.SetTree(tree[:]); err != nil {
							t.Fatal(err)
						}
					}
					if stream.Output() != mode || len(stream.Nodes()) != 0 {
						t.Fatal("stale materialization survived reset")
					}
					f := commit(t, &stream, 1, base, tc.text[:cut], "", tc.text[cut:])
					x := f.Raw.Expr
					if x.Last.Numerator != tc.num || x.Last.Denominator != tc.den || x.True != tc.yes || x.False != tc.no || x.Unknown != tc.unknown || x.Assignments != 0 {
						t.Fatalf("mode %d cut %d retained another expression's value or truth state", mode, cut)
					}
					stats := stream.Stats()
					if f != ref.facts || stats.RawBytes != len(tc.text) || stats.MatcherSteps != len(tc.text) || stats.Dropped != 0 || stats.Fields != 1 {
						t.Fatalf("materialization changed facts or work at cut=%d mode=%d", cut, mode)
					}
					if mode == ragel.TreeOutput {
						delivered = stream.Nodes()
					} else if len(stream.Nodes()) != 0 {
						t.Fatal("unrequested tree retained")
					}
					if mode == ragel.SummaryOutput {
						if stats.Events != 0 || len(delivered) != 0 {
							t.Fatal("summary emitted expression nodes")
						}
					} else if stats != ref.stats || !reflect.DeepEqual(delivered, ref.events) {
						t.Fatalf("materialized events differ at split %d mode=%d", cut, mode)
					}
				}
			}
		})
	}
}

func TestNextCoverageComparisonRoles(t *testing.T) {
	for _, tc := range []struct {
		name, left, right, op, encoded string
		yes, no, unknown               int
	}{
		{"greater", "7.50/3", "2", ">", "%3E", 1, 0, 0},
		{"equal-limit", "7.50/3", "2.5", ">", "%3E", 0, 1, 0},
		{"inclusive-limit", "7.50/3", "2.5", ">=", "%3E%3D", 1, 0, 0},
		{"unit", "price/3", "2.5", ">=", "%3E%3D", 0, 0, 1},
		{"missing-value", "3/(2-2)", "2.5", "<", "%3C", 0, 0, 1},
		{"fraction", "0.1*3", "0.30", "<=", "%3C%3D", 1, 0, 0},
		{"near-fraction", "0.1*3", "0.29", "<=", "%3C%3D", 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wireText := tc.left + tc.encoded + tc.right
			text := tc.left + tc.op + tc.right
			solo := vecplan.Payload([]byte(text)).Raw.Expr
			if solo.True != tc.yes || solo.False != tc.no || solo.Unknown != tc.unknown || solo.Assignments != 0 ||
				solo.Last.Known() != (tc.unknown == 0) || solo.Last.Known() && (solo.Last.Numerator != int64(tc.yes) || solo.Last.Denominator != 1) {
				t.Fatalf("standalone truth disagrees with the numerical oracle: %+v", solo)
			}
			for _, q := range []bool{true, false} {
				name, val, view := plans.FormName, plans.FormValue, ragel.FormView
				if q {
					name, val, view = plans.QueryName, plans.QueryValue, ragel.PercentView
				}
				// Equal raw spellings at distinct roles and offsets. The
				// following pair must have no comparison or assignment.
				pairs := wireText + "=" + wireText + "&unit=kg"
				wire := nextPairWire(q, pairs)
				start := base + strings.Index(wire, pairs)
				m := checkFrame(t, plans.Request(), wire)
				fields := m.only(name, val)
				if len(fields) != 4 || m.status != 0 {
					t.Fatalf("carrier framing query=%t fields=%d status=%d", q, len(fields), m.status)
				}
				for i, f := range fields {
					x := f.Derived.Expr
					if i >= 2 {
						if x.True+x.False+x.Unknown+x.Assignments != 0 {
							t.Fatalf("comparison entered adjacent units field %d", i)
						}
						continue
					}
					role := name
					if i == 1 {
						role = val
					}
					off := start + i*(len(wireText)+1)
					if f.Role != role || f.RawStart != off || f.RawEnd != off+len(wireText) || f.Derived.View != view ||
						f.Derived.Bytes != len(text) || x.True != tc.yes || x.False != tc.no || x.Unknown != tc.unknown || x.Assignments != 0 ||
						x.Last != solo.Last || x.Reductions != solo.Reductions || x.Numbers != solo.Numbers {
						t.Errorf("comparison changed across carrier or role at slot %d, query=%t", i, q)
					}
					n := 0
					for _, e := range m.events {
						if e.Field != f.Ordinal || e.Kind != ragel.GrammarComparison || e.View != view && e.Also != view {
							continue
						}
						n++
						op := e.Operator
						if e.Role != role || e.RawStart != off || e.RawEnd != off+len(wireText) || e.Start != 0 || e.End != len(text) ||
							e.Value != solo.Last || op.Start != len(tc.left) || op.End != len(tc.left)+len(tc.op) ||
							op.RawStart != off+len(tc.left) || op.RawEnd != off+len(tc.left)+len(tc.encoded) {
							t.Errorf("comparison source mismatch query=%t slot=%d op=[%d,%d)", q, i, op.RawStart, op.RawEnd)
						}
					}
					if n != 1 {
						t.Errorf("comparison committed %d times in slot=%d query=%t", n, i, q)
					}
				}
			}
		})
	}
}

// A quotation may contain numerals, punctuation and a complete-looking
// formula without supplying an independent arithmetic expression.
func TestNextCoverageQuotedNumbers(t *testing.T) {
	const plain = "12/3>2"
	for _, tc := range []struct {
		name, text       string
		quoted, positive bool
	}{
		{"literal", "\"12/3>2\"", true, false},
		{"caption", "tag \"12/3>2\" kg", true, false},
		{"single", "'12/3>2'", true, false},
		{"label", "\"dose\" 12/3>2", true, true},
		{"formula", plain, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := observe(t, vecplan.AnyText(), tc.text, ragel.TreeOutput, true)
			summary := observe(t, vecplan.AnyText(), tc.text, ragel.SummaryOutput, false)
			x := tree.facts.Raw.Expr
			if tree.facts != summary.facts || x.False+x.Unknown+x.Assignments != 0 || (x.True == 1) != tc.positive || x.True > 1 {
				t.Errorf("quoted text changed truth or escaped the local expression: true=%d false=%d unknown=%d", x.True, x.False, x.Unknown)
			}
			quoted, arithmetic, comparisons := 0, 0, 0
			for _, e := range tree.events {
				switch e.Kind {
				case ragel.GrammarQuoted:
					quoted++
					if e.RawStart != base+e.Start || e.RawEnd != base+e.End || e.End-e.Start < 2 || tc.text[e.Start] != tc.text[e.End-1] {
						t.Errorf("quote lost an endpoint at node %d", e.Node)
					}
				case ragel.GrammarArithmetic:
					arithmetic++
				case ragel.GrammarComparison:
					comparisons++
					if e.Start != len(tc.text)-len(plain) || e.End != len(tc.text) {
						t.Error("comparison borrowed a quoted operand")
					}
				}
			}
			wantQuotes, wantMath := 0, 0
			if tc.quoted {
				wantQuotes = 1
			}
			if tc.positive {
				wantMath = 1
			}
			if quoted != wantQuotes || comparisons != wantMath || arithmetic != wantMath {
				t.Errorf("quote boundary lost: quotes=%d reductions=%d comparisons=%d", quoted, arithmetic, comparisons)
			}
		})
	}
}

func TestNextCoverageInterruptedComparison(t *testing.T) {
	for _, prefix := range []string{"12/3>", "12/3>=", "12/3>4e", "12/3>4e-"} {
		t.Run(prefix, func(t *testing.T) {
			// A feed boundary is not a field boundary.
			var s ragel.GrammarStream
			var evidence []ragel.GrammarEvent
			s.Reset(vecplan.AnyText(), func(e ragel.GrammarEvent) { evidence = append(evidence, e) })
			if err := s.Begin(1, base); err != nil {
				t.Fatal(err)
			}
			if err := s.Feed([]byte(prefix)); err != nil {
				t.Fatal(err)
			}
			for _, e := range evidence {
				if e.Kind == ragel.GrammarComparison {
					t.Error("comparison committed before the final number was complete")
				}
			}
			partial, err := s.End()
			if err != nil {
				t.Fatal(err)
			}
			x := partial.Raw.Expr
			if x.True+x.False+x.Unknown != 0 || x.Status&ragel.Invalid == 0 {
				t.Errorf("unclosed comparison produced a truth result or lost invalid status: true=%d false=%d unknown=%d status=%d", x.True, x.False, x.Unknown, x.Status)
			}
			seenChild := 0
			for _, e := range evidence {
				if e.Kind == ragel.GrammarComparison {
					t.Error("unfinished right side committed comparison evidence")
				}
				if e.Kind == ragel.GrammarArithmetic && e.RawStart == base && e.RawEnd == base+4 && e.Value == (ragel.Constant{Numerator: 4, Denominator: 1}) {
					seenChild++
				}
			}
			if seenChild != 1 {
				t.Errorf("interruption lost the independently completed child, count=%d", seenChild)
			}
			childEnd := len(evidence)
			separate := commit(t, &s, 2, base+len(prefix)+1, "2")
			if separate.Raw.Expr.True+separate.Raw.Expr.False+separate.Raw.Expr.Unknown != 0 || separate.Raw.Expr.Numbers != 1 || separate.Status != 0 {
				t.Error("a separate field completed an earlier comparison")
			}
			for _, e := range evidence[childEnd:] {
				if e.Role != 2 || e.RawStart < separate.RawStart || e.RawEnd > separate.RawEnd || e.Kind == ragel.GrammarComparison {
					t.Fatal("late comparison reference crossed field end")
				}
			}
			s.Reset(vecplan.AnyText(), nil)
			joined := commit(t, &s, 1, base, prefix, "2")
			yes := 1
			if strings.HasSuffix(prefix, "4e") {
				yes = 0
			}
			if v := joined.Raw.Expr; v.True != yes || v.False != 1-yes || v.Unknown != 0 || v.Status != 0 {
				t.Errorf("valid numeric continuation did not recover the intended comparison: true=%d false=%d status=%d", v.True, v.False, v.Status)
			}
		})
	}
}

func TestNextCoverageTreeCapacity(t *testing.T) {
	const text = "12-(3+2)"
	ref := observe(t, vecplan.AnyText(), text, ragel.EvidenceOutput, true)
	size := len(ref.events)
	if size < 4 {
		t.Fatal("expected arithmetic children and a group")
	}
	buf := make([]ragel.GrammarEvent, size+1)
	var stream ragel.GrammarStream
	for _, limit := range []int{1, size - 1, size, size + 1, 1, size} {
		stream.Reset(vecplan.AnyText(), nil)
		if err := stream.SetTree(buf[:limit:limit]); err != nil {
			t.Fatal(err)
		}
		f := commit(t, &stream, 1, base, "12-(", "3+2", ")")
		got, stats := stream.Nodes(), stream.Stats()
		if f.Raw.Expr.Last != (ragel.Constant{Numerator: 7, Denominator: 1}) || stats.MatcherSteps != len(text) {
			t.Errorf("tree storage changed arithmetic or work at capacity %d", limit)
		}
		if len(got) > limit || len(got) != stats.Events || limit < size && stats.Dropped == 0 && f.Status&ragel.Overflow == 0 {
			t.Errorf("tree capacity %d lost its visible bound, nodes=%d events=%d dropped=%d", limit, len(got), stats.Events, stats.Dropped)
		}
		for i, e := range got {
			if e.Node != i+1 || e.Left < 0 || e.Right < 0 || e.Left >= e.Node || e.Right >= e.Node {
				t.Errorf("materialized node has an out-of-range reference at capacity %d index %d", limit, i)
			}
		}
		if limit >= size && (f != ref.facts || stats != ref.stats || !reflect.DeepEqual(got, ref.events)) {
			t.Errorf("exact or larger tree retained clipping from a previous use at capacity %d", limit)
		}
	}
}

// Exercise the component plan outside of HTTP with the exact same field.
// A bounded stream must distinguish computed meaning from delivery of the
// event that describes it. A larger observation budget is a control only.
func TestNextCoverageAmountBudget(t *testing.T) {
	const text = "12.50*2"
	const small, normal, wide = 64, 256, 512
	plansByLimit := map[int]*ragel.GrammarPlan{}
	for _, n := range []int{small, normal, wide} {
		p, err := vecplan.Compile(ragel.GrammarLimits{Events: n})
		if err != nil {
			t.Fatal(err)
		}
		p, err = p.WithView(ragel.PercentView)
		if err != nil {
			t.Fatal(err)
		}
		plansByLimit[n] = p
	}
	for _, width := range []int{82, 83, 84, 129} {
		pad := strings.Repeat("%20", width)
		input := pad + text + "%20"
		summary := observe(t, plansByLimit[small], input, ragel.SummaryOutput, true)
		if summary.facts.Derived.Expr.Last != (ragel.Constant{Numerator: 25, Denominator: 1}) || summary.stats.Events != 0 || summary.stats.Dropped != 0 {
			t.Fatalf("unrequested materialization depleted the budget at padding %d", width)
		}
		wantEvents := 0
		for _, limit := range []int{wide, normal, small} {
			got := observe(t, plansByLimit[limit], input, ragel.EvidenceOutput, true)
			if limit == wide {
				wantEvents = got.stats.Events
			}
			if got.facts.Derived.Expr != summary.facts.Derived.Expr || got.stats.MatcherSteps != summary.stats.MatcherSteps {
				a, b := reflect.ValueOf(got.facts.Derived.Expr), reflect.ValueOf(summary.facts.Derived.Expr)
				var changed []string
				for i := 0; i < a.NumField(); i++ {
					if !a.Field(i).Equal(b.Field(i)) {
						changed = append(changed, a.Type().Field(i).Name)
					}
				}
				t.Errorf("materialization changed expression or work at padding=%d limit=%d changed=%v value=%v state=%v/%v steps=%d/%d", width, limit, changed, got.facts.Derived.Expr.Last, got.facts.Derived.Expr.State, summary.facts.Derived.Expr.State, got.stats.MatcherSteps, summary.stats.MatcherSteps)
			}
			if x := got.facts.Derived.Expr; x.Last != (ragel.Constant{Numerator: 25, Denominator: 1}) || x.Numbers != 2 || x.Reductions != 1 || x.True+x.False+x.Unknown != 0 {
				t.Errorf("event budget changed the mathematical result at padding=%d limit=%d", width, limit)
			}
			clipped := limit < wantEvents
			if got.stats.Events != min(limit, wantEvents) || (got.stats.Dropped != 0) != clipped || (got.facts.Status&ragel.Overflow != 0) != clipped {
				t.Errorf("unclear event truncation padding=%d limit=%d events=%d dropped=%d overflow=%t", width, limit, got.stats.Events, got.stats.Dropped, got.facts.Status&ragel.Overflow != 0)
			}
			count := 0
			for _, e := range got.events {
				if e.Kind != ragel.GrammarArithmetic || e.View != ragel.PercentView || e.Op != ragel.Times {
					continue
				}
				count++
				if e.RawStart != base+len(pad) || e.RawEnd != base+len(pad)+len(text) || e.Value.Numerator != 25 || e.Value.Denominator != 1 {
					t.Error("retained numeric event has the wrong interval or value")
				}
			}
			if !clipped && count != 1 || count > 1 {
				t.Errorf("unexpected arithmetic delivery count=%d clipped=%t at padding=%d limit=%d", count, clipped, width, limit)
			}
			t.Logf("amount work padding=%d limit=%d events=%d dropped=%d overflow=%t witness=%d summary-committed=%t evidence-uncertain=%t", width, limit, got.stats.Events, got.stats.Dropped, got.facts.Status&ragel.Overflow != 0, count, summary.facts.Derived.Expr.State == ragel.Committed, got.facts.Derived.Expr.State == ragel.Uncertain)
		}
	}
}
