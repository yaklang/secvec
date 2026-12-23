package morpheme

import (
	"strings"
	"testing"
)

func TestLiteralProofAndViewPrefix(t *testing.T) {
	ws := NewWorkspace()
	n := "3758629016738123467123876789123456789"
	for _, tc := range []struct {
		expr string
		want EvalTruth
	}{
		{n + "0=" + n + "0", TruthConstantTrue},
		{n + "0=" + n + "1", TruthOverflow}, // equal key, different witness
		{n + "0=" + strings.Repeat("0", 22) + n + "0", TruthConstantTrue},
		{"-" + n + "0<" + n + "0", TruthConstantTrue},
		{strings.Repeat("9", 90) + "=" + strings.Repeat("9", 90), TruthOverflow},
		{"-0x10 < -14", TruthConstantTrue},
		{"-0x8000000000000000 < 15", TruthConstantTrue},
		{"0x10000000000000000=18446744073709551616", TruthConstantTrue},
		{"9223372036854775807+1=0", TruthOverflow},
		{"0x24 = 36", TruthConstantTrue},
		{"1+%32=3", TruthConstantTrue},
		{"1+２=３", TruthConstantTrue},
		{"1+2%3D3", TruthConstantTrue},
		{"3.2.7=1.0.0", TruthUnknown},
		{"1.12345678900001=1.12345678900002", TruthOverflow},
		{"1e999=9e999", TruthOverflow},
		{"1e-999=0", TruthOverflow},
		{"42+1=44", TruthConstantFalse},
	} {
		for _, chunk := range []int{1, 7, len(tc.expr)} {
			ws.Reset(DefaultConfig())
			for i := 0; i < len(tc.expr); i += chunk {
				ws.FeedChunk([]byte(tc.expr[i:min(i+chunk, len(tc.expr))]))
			}
			ws.Finish()
			c := ws.EffectiveComposites()
			if len(c) == 0 || c[len(c)-1].Truth != tc.want || ws.Status.HasOverflow() {
				t.Errorf("expr=%q chunk=%d want %d, got %+v status=%d", tc.expr, chunk, tc.want, c, ws.Status)
				break
			}
		}
	}
}

func TestTransportFlushesEveryKindOfCarry(t *testing.T) {
	ws := NewWorkspace()
	for _, p := range []struct{ a, b string }{
		{"12'", "23=23"}, {"a/*", "*/ 23=23"}, {"9+", "-1=2"}, {"%2", "3=3"},
		{"( (", "1+2=3"}, {strings.Repeat(string(rune(96)), 3) + "\n", "90=90"},
		{string([]byte{0xc2}), string([]byte{0x85}) + "4=4"},
	} {
		ws.Reset(DefaultConfig())
		ws.FeedChunk([]byte(p.a))
		ws.InsertTransportBoundary()
		ws.FeedChunk([]byte(p.b))
		ws.Finish()
		solo := NewWorkspace()
		solo.Scan([]byte(p.b), DefaultConfig())
		for _, x := range ws.EffectiveIslands() {
			if x.RawStart < uint32(len(p.a)) && x.RawEnd > uint32(len(p.a)) || x.FieldID == 1 && x.FragMask&^solo.EffectiveFragments() != 0 {
				t.Fatalf("carry from %q to %q: %+v", p.a, p.b, x)
			}
		}
		want := solo.EffectiveComposites()
		for _, c := range ws.EffectiveComposites() {
			if c.FieldID != 1 {
				continue
			}
			c.FieldID = 0
			c.RawStart -= uint32(len(p.a))
			c.RawEnd -= uint32(len(p.a))
			if len(want) == 0 || c != want[0] {
				t.Fatalf("foreign context %+v for %q, %q; isolated %+v", c, p.a, p.b, want)
			}
			want = want[1:]
		}
		if len(want) > 0 {
			t.Fatalf("lost %q after %q: %+v", p.b, p.a, want)
		}
	}
}

func TestDecodedQuoteKeepsOriginalHalfOpenSpan(t *testing.T) {
	w := NewWorkspace()
	for _, q := range []string{"%27", "＇", `\u0027`} {
		b := []byte("42" + q + " ")
		w.Scan(b, DefaultConfig())
		a := w.DerivedAtoms()
		if len(a) != 2 || a[1].Kind != AtomQuote || a[1].RawStart != 2 || int(a[1].RawEnd) != len(b)-1 || a[1].Transform == 0 {
			t.Errorf("decoded delimiter %q: %+v", q, a)
		}
	}
}

func TestLocalBindingFollowsExpressionNotDocument(t *testing.T) {
	w := NewWorkspace()
	for _, x := range []struct {
		input                       string
		anchored, truth, terminated bool
	}{
		{"54' OR 30+2=32--", true, true, true},
		{"54' OR 30+2=32 and more words", false, false, false},
		{"54' OR 30+2=32 text follows", true, true, false},
		{"54' OR 30+2=39--", true, false, true},
		{"54' AND (2+3=5)", true, true, false},
		{"54' OR 7/0=7", false, false, false},
		{"54' other prose 11 OR 30+2=32", false, false, false},
		{"54' other prose 11 OR 30+2=32--", false, false, false},
	} {
		w.Scan([]byte(x.input), DefaultConfig())
		found := false
		for _, i := range w.EffectiveIslands() {
			h, b := i.Head, i.Binding
			if h.Kind != CompPredicateFragment || !b.Numeric || b.Edge == AtomNone {
				continue
			}
			found = true
			if !i.FragMask.Has(FragLeftOpenFragment) || h.RawStart != 0 || b.EdgeStart != 2 || h.RawEnd != b.OperandEnd || b.Terminated != x.terminated ||
				(b.OperandTruth == TruthConstantTrue) != x.truth || h.Truth != i.Truth || i.AtomCount == 0 {
				t.Errorf("incorrect binding for %q: %+v", x.input, i)
			}
		}
		if found != x.anchored {
			t.Errorf("anchored=%v for %q: %+v", found, x.input, w.EffectiveIslands())
		}
	}
}

func TestTopKRetainsBindingAfterPrefixEviction(t *testing.T) {
	w := NewWorkspace()
	const expr = "54' OR 30+2=32"
	p := strings.Repeat("example prose ", 1100) + strings.Repeat("2+4; ", 60)
	raw := []byte(p + expr + "--" + strings.Repeat(" text", 3110))
	w.Reset(DefaultConfig())
	for i := 0; i < len(raw); i += 37 {
		w.FeedChunk(raw[i:min(i+37, len(raw))])
	}
	w.Finish()
	for _, i := range w.EffectiveIslands() {
		if i.Head.Kind == CompPredicateFragment && i.Binding.Numeric && i.Binding.Terminated &&
			i.Binding.OperandTruth == TruthConstantTrue && int(i.Head.RawStart) == len(p) && string(raw[i.Head.RawStart:i.Head.RawEnd]) == expr {
			return
		}
	}
	t.Fatal("local relation lost beyond retained atom prefix")
}

func TestClauseRequiresContinuation(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"1e0UNION", "30px", "12em", "12UNION unknown", "3.4.5UNION SELECT 9", "500ms duration"} {
		w.Scan([]byte(v), DefaultConfig())
		for _, i := range w.EffectiveIslands() {
			if i.Head.Kind == CompClause {
				t.Fatalf("single suffix became a clause: %+v", i)
			}
		}
	}
	w.Scan([]byte("1e0UNION SELECT 9"), DefaultConfig())
	is := w.EffectiveIslands()
	if len(is) != 1 || is[0].Head.Kind != CompClause || is[0].Binding.Edge != AtomScientificNumberCandidate {
		t.Fatalf("missing structural continuation: %+v", is)
	}
}

func TestOnlyClosedSingleExpressionCarriesTruth(t *testing.T) {
	ws := NewWorkspace()
	for _, expr := range []string{"(3]=3", "(7 3)=3", "(2,3)=3", "[3]=3", "{3}=3", "obj[3]=3", "f(3)=3", "{{3}}=3"} {
		ws.Scan([]byte(expr), DefaultConfig())
		for _, c := range ws.EffectiveComposites() {
			if c.Truth == TruthConstantTrue || c.Truth == TruthConstantFalse {
				t.Fatalf("unproven reduction %q: %+v", expr, c)
			}
		}
	}
	ws.Scan([]byte("(1+2)=3"), DefaultConfig())
	cs := ws.EffectiveComposites()
	if len(cs) == 0 || cs[len(cs)-1].Truth != TruthConstantTrue {
		t.Fatalf("lost grouped constant: %+v", cs)
	}
}

func TestBoundedRecordPathAndAdjacentClosers(t *testing.T) {
	ws := NewWorkspace()
	const prefix = `{"entry":`
	for _, n := range []int{1, 2, 7, 16, 21, 24} {
		input := strings.Repeat(prefix, n) + "3" + strings.Repeat("}", n)
		ws.Reset(DefaultConfig())
		for i := 0; i < len(input); i++ {
			ws.FeedChunk([]byte(input[i : i+1]))
		}
		ws.Finish()
		if ws.Status.HasOverflow() || ws.EffectiveFragments().Has(FragUnmatchedDelimiter) || ws.Ledger.PeakStackDepth > MaxExprStackDepth {
			t.Fatalf("n=%d status=%d fragments=%x depth=%d", n, ws.Status, ws.EffectiveFragments(), ws.Ledger.PeakStackDepth)
		}
		groups, members := 0, 0
		for _, c := range ws.EffectiveComposites() {
			switch c.Kind {
			case CompGroupExpr:
				groups++
				if int(c.RawStart) != (n-groups)*len(prefix) || int(c.RawEnd) != len(input)-(n-groups) {
					t.Fatalf("group %d/%d %+v", groups, n, c)
				}
			case CompKeyValuePair:
				members++
				if int(c.RawStart) != (n-members)*len(prefix)+1 || int(c.RawEnd) != len(input)-(n-members)-1 {
					t.Fatalf("member %d/%d %+v", members, n, c)
				}
			case CompSubshellOrTemplate:
				t.Fatalf("record closers merged: %+v", c)
			}
		}
		if groups != n || members != n {
			t.Fatalf("lost %d groups or %d members", n-groups, n-members)
		}
	}
	for _, input := range []string{"{{item}}", "${item}", `{"x":{"y":2},"t":{{item}}}`, `f({"x":{"n":4}}, item)`, strings.Repeat("value.next[", 8) + "1" + strings.Repeat("]", 8)} {
		ws.Scan([]byte(input), DefaultConfig())
		if ws.Status.HasOverflow() || ws.EffectiveFragments().Has(FragUnmatchedDelimiter) {
			t.Errorf("%q: status=%d fragments=%x", input, ws.Status, ws.EffectiveFragments())
		}
	}
	for _, prefix := range []string{"(", "[", "a(", prefix} {
		ws.Scan([]byte(strings.Repeat(prefix, 3*MaxExprStackDepth)+"7"), DefaultConfig())
		if ws.Status&StatusOverflowDepth == 0 || !ws.Status.IsIncomplete() || ws.Ledger.PeakStackDepth > MaxExprStackDepth {
			t.Errorf("lost depth limit for %q", prefix)
		}
	}
}
