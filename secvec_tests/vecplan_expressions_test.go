package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestPrecedence(t *testing.T) {
	for _, tc := range []struct {
		s                       string
		num, den                int64
		ok, no, unknown, assign int
	}{
		{"price=10+20*3", 70, 1, 0, 0, 0, 1},
		{"hello 1 + 2 * 3 = 7 world", 1, 1, 1, 0, 0, 0},
		{"(.5 + 0.25) / 3", 1, 4, 0, 0, 0, 0},
		{"-7+2*3=-1", 1, 1, 1, 0, 0, 0},
		{"8-4-2", 2, 1, 0, 0, 0, 0},
		{"2*(3+4)==15", 0, 1, 0, 1, 0, 0},
		{"0x10=1.6e1", 1, 1, 1, 0, 0, 0},
		{"1/3*3=1", 1, 1, 1, 0, 0, 0},
		{"1/0==0", 0, 0, 0, 0, 1, 0},
		{"9223372036854775807+1==0", 0, 0, 0, 0, 1, 0},
		{"1111111111111111111111111=1111111111111111111111112", 0, 0, 0, 0, 1, 0},
		{"3/* a */+2=5", 1, 1, 1, 0, 0, 0},
		{"'1=1'", 0, 0, 0, 0, 0, 0},
		{"hello", 0, 0, 0, 0, 0, 0},
	} {
		r := run(t, vecplan.AnyText(), tc.s, 0)
		f := r.facts.Raw.Expr
		if f.Last.Numerator != tc.num || f.Last.Denominator != tc.den || f.True != tc.ok || f.False != tc.no || f.Unknown != tc.unknown || f.Assignments != tc.assign {
			t.Errorf("%q %+v", tc.s, f)
		}
		for i := 1; i <= len(tc.s); i++ {
			z := run(t, vecplan.AnyText(), tc.s, i)
			if !reflect.DeepEqual(z, r) {
				t.Fatalf("%q changes at %d", tc.s, i)
			}
		}
	}
}

func TestAnyTextTree(t *testing.T) {
	for _, raw := range []string{"price=10+20*3", "obj.axios(url)", "'fetch(x)'", "hello 1+2*3=7 world", "(3+4)*5"} {
		var p ragel.GrammarStream
		var nodes [48]ragel.GrammarEvent
		p.Reset(vecplan.AnyText(), nil)
		if p.Output() != ragel.SummaryOutput {
			t.Fatal("default mode")
		}
		if err := p.SetTree(nodes[:]); err != nil {
			t.Fatal(err)
		}
		if p.Output() != ragel.TreeOutput {
			t.Fatal("tree mode")
		}
		_ = p.Begin(1, 0)
		_ = p.Feed([]byte(raw))
		f, err := p.End()
		if err != nil || f != vecplan.Payload([]byte(raw)) {
			t.Fatal(raw, err)
		}
		var count int
		for _, n := range p.Nodes() {
			if n.RawStart < 0 || n.RawEnd > len(raw) || n.Left >= n.Node || n.Right >= n.Node {
				t.Fatal(n)
			}
			switch n.Kind {
			case ragel.GrammarAssignment:
				sum := nodes[n.Right-1]
				if sum.Op != ragel.Add || nodes[sum.Right-1].Op != ragel.Times || sum.Value.Numerator != 70 {
					t.Fatalf("bad tree %+v", sum)
				}
				count++
			case ragel.GrammarComparison:
				if raw[n.RawStart:n.RawEnd] != "1+2*3=7" {
					t.Fatal("scope", n)
				}
			case ragel.GrammarCall:
				if nodes[n.Left-1].Kind != ragel.GrammarMember || nodes[n.Right-1].Kind != ragel.GrammarArguments {
					t.Fatal("bad call", n)
				}
			}
		}
		if raw == "price=10+20*3" && count != 1 {
			t.Fatal("missing root")
		}
	}
}

func TestPartialTreeModes(t *testing.T) {
	var s ragel.GrammarStream
	var arena [2]ragel.GrammarEvent
	s.Reset(vecplan.AnyText(), nil)
	if err := s.SetTree(arena[:]); err != nil {
		t.Fatal(err)
	}
	_ = s.Begin(16, 17)
	_ = s.Feed([]byte("1+"))
	if s.Status()&(ragel.Partial|ragel.Pending) != ragel.Partial|ragel.Pending {
		t.Fatal(s.Status())
	}
	_ = s.Feed([]byte("2*3"))
	f, _ := s.End()
	if f.Status&ragel.Overflow == 0 || s.Stats().Dropped == 0 || len(s.Nodes()) != 2 || f.Raw.Expr.State != ragel.Uncertain {
		t.Fatal("tree budget", s.Stats(), f.Raw.Expr)
	}
	s.Reset(vecplan.AnyText(), nil)
	_ = s.Begin(14, 18)
	_ = s.Feed([]byte("plain"))
	f, _ = s.End()
	if len(s.Nodes()) != 0 || s.Stats().Events != 0 || f.Raw.Expr.State != ragel.Dormant {
		t.Fatal("leaked tree or frame", f, s.Stats())
	}
}

func TestAnyTextSteadyState(t *testing.T) {
	b := []byte("price=10+20*3; axios(url)")
	if n := testing.AllocsPerRun(200, func() {
		f := vecplan.Payload(b)
		if f.Raw.Expr.Assignments != 1 || !vecplan.Project(f.Raw).Has(vecplan.NetworkCall) {
			t.Fatal(f.Raw.Expr)
		}
	}); n != 0 {
		t.Fatalf("summary allocations %v", n)
	}
}

func TestLocalNumberRecoveryDoesNotPoisonField(t *testing.T) {
	f := vecplan.Payload([]byte("0ec_-0a0Aebd2 2+3=5"))
	if f.Status != 0 || f.Raw.Expr.Status&ragel.Recovered == 0 || f.Raw.Expr.True != 1 || f.Raw.Expr.State != ragel.Committed {
		t.Fatalf("field status %v, reducer %+v", f.Status, f.Raw.Expr)
	}
}
