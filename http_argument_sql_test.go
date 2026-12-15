//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// These are formatting expressions over character codes. Neither a
// left-hand expression by itself nor a projection in a report qualifies.
func TestConstructedOperandBinding(t *testing.T) {
	const left = "chr(65) || char(66) || nchar(67)"
	const right = "label(reverse(chr(65)),null)"
	const prefix = "12 and " + left + " = "
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(reduceSQLArgument)
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{prefix + right, true},
		{prefix + "label(trim(chr(65)||char(66)),7)", true},
		{"select " + left + " = " + right + " from report", false},
		{"order 12 and " + left + " = " + right, false},
		{left + " = " + right, false},
		{"12 and char(65)||char(66) = " + right, false},
		{strings.Replace(prefix, "||", "| |", 1) + right, false},
		{strings.Replace(prefix, "(66)", "(title)", 1) + right, false},
		{prefix + "label(chr(65))", false},
		{prefix + "label(1||chr(65))", false},
		{prefix + "label(reverse(1),chr(65))", false},
		{prefix + "label(reverse(1)),chr(65)", false},
		{prefix + "label(reverse(chr(65)),)", false},
		{prefix + "label(reverse(chr(65))", false},
		{prefix + "label(reverse(chr(65)),null) text", false},
		{prefix + strings.Repeat("f(", 9) + "chr(65)" + strings.Repeat(")", 9), false},
	} {
		b := []byte(tc.expr)
		for cut := 0; cut <= len(b); cut++ {
			s.Reset()
			s.Push(b[:cut])
			s.Push(b[cut:])
			v := s.Finish()
			a := completedArgument(v, s.Reduction())
			if a == nil || a.constructedComparison(v) != tc.want {
				t.Fatalf("cut=%d expression=%q expected=%t", cut, tc.expr, tc.want)
			}
			if tc.want {
				v.SQL.Status |= ragel.SyntaxTokenLimit
				if a.constructedComparison(v) {
					t.Fatal("accepted a partial comparison")
				}
			}
		}
	}
}

func TestConstructedOperandSource(t *testing.T) {
	const left = "12 and chr(65) || chr(66) || chr(67) = "
	const right = "label(reverse(chr(65)),null)"
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	arg := url.QueryEscape(left + right)
	for _, opt := range []HTTPStructureOptions{{}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAdaptive, MaxBytes: 16}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for i, q := range []string{arg, url.QueryEscape(left) + "&value=" + url.QueryEscape(right), url.QueryEscape(arg), arg + "%"} {
			raw := []byte("GET /report?label=" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
			r, advice, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == HTTPBehaviorSQL) != (i == 0) ||
				i == 0 && (!r.Alert || r.Incomplete || r.Evidence.Location != LocQuery || advice.Basis != HTTPBasisUnknown) {
				t.Fatalf("mode=%d case=%d evidence=%+v basis=%d err=%v", opt.Mode, i, r.Evidence, advice.Basis, err)
			}
		}
	}
}

// Test the grammar over synthetic roles. Values, routes and identifiers
// do not participate in this fixture.
func sqlRoleSequence(seq []byte, gaps ...int) argumentState {
	var a argumentState
	for i, c := range seq {
		if i < 16 {
			a[argHead+i/8] |= uint64(c) << (8 * (i % 8))
		}
		a[argSuffix] = a[argSuffix]<<8 | uint64(c)
		a[argCount]++
	}
	for _, i := range gaps {
		a[argGaps] |= 1 << i
	}
	return a
}

func TestArgumentSQLRoleBoundaries(t *testing.T) {
	for _, tc := range []struct {
		seq      []byte
		gaps     []int
		stats    ragel.SQLSyntax
		critical []int
	}{
		{[]byte{argName, '"', '-', '-'}, nil, ragel.SQLSyntax{}, []int{1, 2, 3}},
		{[]byte{argBool, argName, '=', argName, '#'}, []int{1}, ragel.SQLSyntax{}, []int{0, 2, 4}},
		{[]byte{argNumber, '|', '|', argName, argIs, argNot, argTruth}, []int{1, 3, 4, 5, 6}, ragel.SQLSyntax{Comparisons: 1}, []int{0, 1, 2, 4, 5, 6}},
		{[]byte{argAs, argName, argFilter, argNumber, '=', argNumber, argBool, argNumber, '=', argNumber}, []int{1, 2, 3, 6, 7}, ragel.SQLSyntax{Bindings: ragel.SQLBindings{LiteralComparisons: 2}}, []int{0, 2, 3, 4, 5, 6, 7, 8, 9}},
		{[]byte{argIf, '(', argNumber, '=', argNumber, ')', argSelect, argNumber, argElse, argMutation, argName, argName, '-', '-'}, nil, ragel.SQLSyntax{Projections: 1, Bindings: ragel.SQLBindings{LiteralComparisons: 1, Mutations: 1}}, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13}},
		{[]byte{'\'', '|', '|', argName, '.', argName, '(', '\'', argName, '\'', ',', '\'', argName, '\'', ')', '|', '|', '\''}, nil, ragel.SQLSyntax{}, []int{0, 1, 2, 4, 6, 7, 9, 10, 11, 13, 14, 15, 16, 17}},
		{[]byte{'\'', argGrant, argName, argTo, argName, ';', argGrant, argName, argTo, argName, ';', '-', '-'}, nil, ragel.SQLSyntax{}, []int{0, 1, 3, 5, 6, 8, 10, 11, 12}},
		{[]byte{argBackup, argDatabase, argName, argTo, argName, '=', '\'', '\\', '\\', argName, '\\', argName, '\''}, nil, ragel.SQLSyntax{Literals: 1, Comparisons: 1}, []int{0, 1, 3, 5, 6, 7, 8, 12}},
	} {
		a := sqlRoleSequence(tc.seq, tc.gaps...)
		if !a.predicate(&tc.stats) {
			t.Fatalf("lost relation %v", tc.seq)
		}
		for i := range tc.seq {
			if a.roleAt(i) != tc.seq[i] {
				t.Fatal("lost a retained role")
			}
		}
		for _, i := range tc.critical {
			u := append([]byte(nil), tc.seq...)
			u[i] = '.'
			if u[i] == tc.seq[i] {
				u[i] = ','
			}
			b := sqlRoleSequence(u, tc.gaps...)
			if b.predicate(&tc.stats) {
				t.Errorf("unrelated roles satisfied predicate %v at %d", tc.seq, i)
			}
		}
		for _, limit := range []ragel.SyntaxStatus{ragel.SyntaxByteLimit, ragel.SyntaxTokenLimit, ragel.SyntaxDepthLimit, ragel.SyntaxTruncated} {
			q := tc.stats
			q.Status |= limit
			if a.predicate(&q) {
				t.Errorf("over budget %v", limit)
			}
		}
	}
}

func TestSQLWordContinuity(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Use an unrelated word to exercise block comment continuity.
	s.SetTokenReducer(func(r *ragel.TokenRegisters, tok ragel.SyntaxToken) {
		if r[0] == 0 || r[1] != 0 && r[1] < 256 {
			step, done := keywordPart("calendar", byte(r[1]), tok, uint64(tok.Start()) != r[0])
			r[1] = uint64(step)
			if done {
				r[1] = 256
			}
		} else {
			r[1] = 0
		}
		r[0] = uint64(tok.End())
	})
	for _, v := range []struct {
		word string
		ok   bool
	}{
		{"cal/**/endar", true}, {"ca/*theme*/len/**/dar", true}, {"CAL/* */endAR", true},
		{"calendar", false}, {"cal/**/ endar", false}, {"cal /* */endar", false}, {"cal/* * /endar", false},
		{"ca/**/cal/**/endar", false}, {"cal/**/endar extra", false}, {"cal/ */endar", false},
	} {
		for i := 0; i <= len(v.word); i++ {
			s.Reset()
			s.Push([]byte(v.word[:i]))
			s.Push([]byte(v.word[i:]))
			s.Finish()
			if (s.Reduction()[1] == 256) != v.ok {
				t.Errorf("cut %d %q", i, v.word)
				break
			}
		}
	}
}

func TestUnrelatedSQLArguments(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(reduceSQLArgument)
	for _, text := range []string{
		"select employee, salary from payroll where salary > 20", "select 'or' as label", "if (a=b) then red else green",
		"or title=blue", "where page=2", "select count(id) from items", "ORDER BY 1", "select @@counter as num",
		"8\" #", "width \" #", "width\" - -", "key=\"blue\" #", "note /* text */", "text /**/text",
		"or x=y -- data", "100 || 200", "query: account is not null", "archive database daily locally",
	} {
		s.Reset()
		s.Push([]byte(text))
		v := s.Finish()
		if (*argumentState)(s.Reduction()).interruptedSQL(&v.SQL) {
			t.Errorf("accepted %q", text)
		}
	}
}
