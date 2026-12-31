//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// These are formatting expressions over character codes. Neither a
// left-hand expression by itself nor a projection in a report qualifies.
func TestConstructedOperandBinding(t *testing.T) {
	const left = "chr(65) || char(66) || nchar(67)"
	const right = "label(reverse(chr(65)),null)"
	const prefix = "12 and " + left + " = "
	scan := argumentContractPlan(t, ragel.SyntaxSQL, ragel.FieldIdentity, nil)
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
			fact := scan(b, cut)
			got, complete := vecplan.ConstructedComparison(fact, 0), fact.Complete()
			if !complete || got != tc.want {
				t.Fatalf("cut=%d expression=%q expected=%t", cut, tc.expr, tc.want)
			}
			if tc.want {
				if vecplan.ConstructedComparison(fact, ragel.SyntaxTokenLimit) {
					t.Fatal("accepted a partial comparison")
				}
			}
		}
	}
}

// Test the grammar over synthetic roles. Values, routes and identifiers
// do not participate in this fixture.
func TestArgumentSQLRoleBoundaries(t *testing.T) {
	role := argumentContractSymbols(t)

	for _, tc := range []struct {
		seq      []ragel.Role
		gaps     []int
		stats    ragel.SQLSyntax
		critical []int
	}{
		{[]ragel.Role{role("name"), '"', '-', '-'}, nil, ragel.SQLSyntax{}, []int{1, 2, 3}},
		{[]ragel.Role{role("bool"), role("name"), '=', role("name"), '#'}, []int{1}, ragel.SQLSyntax{}, []int{0, 2, 4}},
		{[]ragel.Role{role("number"), '|', '|', role("name"), role("is"), role("not"), role("truth")}, []int{1, 3, 4, 5, 6}, ragel.SQLSyntax{Comparisons: 1}, []int{0, 1, 2, 4, 5, 6}},
		{[]ragel.Role{role("as"), role("name"), role("filter"), role("number"), '=', role("number"), role("bool"), role("number"), '=', role("number")}, []int{1, 2, 3, 6, 7}, ragel.SQLSyntax{Bindings: ragel.SQLBindings{LiteralComparisons: 2}}, []int{0, 2, 3, 4, 5, 6, 7, 8, 9}},
		{[]ragel.Role{role("if"), '(', role("number"), '=', role("number"), ')', role("select"), role("number"), role("else"), role("mutation"), role("name"), role("name"), '-', '-'}, nil, ragel.SQLSyntax{Projections: 1, Bindings: ragel.SQLBindings{LiteralComparisons: 1, Mutations: 1}}, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13}},
		{[]ragel.Role{'\'', '|', '|', role("name"), '.', role("name"), '(', '\'', role("name"), '\'', ',', '\'', role("name"), '\'', ')', '|', '|', '\''}, nil, ragel.SQLSyntax{}, []int{0, 1, 2, 4, 6, 7, 9, 10, 11, 13, 14, 15, 16, 17}},
		{[]ragel.Role{'\'', role("grant"), role("name"), role("to"), role("name"), ';', role("grant"), role("name"), role("to"), role("name"), ';', '-', '-'}, nil, ragel.SQLSyntax{}, []int{0, 1, 3, 5, 6, 8, 10, 11, 12}},
		{[]ragel.Role{role("backup"), role("database"), role("name"), role("to"), role("name"), '=', '\'', '\\', '\\', role("name"), '\\', role("name"), '\''}, nil, ragel.SQLSyntax{Literals: 1, Comparisons: 1}, []int{0, 1, 3, 5, 6, 7, 8, 12}},
	} {
		rel := vecplan.RoleRelations(tc.seq, tc.gaps)
		retained, ok := rel.Roles(), rel.Predicate(tc.stats)
		if !ok || len(retained) != len(tc.seq) {
			t.Fatalf("lost relation %v", tc.seq)
		}
		for i := range tc.seq {
			if retained[i] != tc.seq[i] {
				t.Fatal("lost a retained role")
			}
		}
		for _, i := range tc.critical {
			u := append([]ragel.Role(nil), tc.seq...)
			u[i] = '.'
			if u[i] == tc.seq[i] {
				u[i] = ','
			}
			if other := vecplan.RoleRelations(u, tc.gaps); other.Predicate(tc.stats) {
				t.Errorf("unrelated roles satisfied predicate %v at %d", tc.seq, i)
			}
		}
		for _, limit := range []ragel.SyntaxStatus{ragel.SyntaxByteLimit, ragel.SyntaxTokenLimit, ragel.SyntaxDepthLimit, ragel.SyntaxTruncated} {
			q := tc.stats
			q.Status |= limit
			if rel.Predicate(q) {
				t.Errorf("over budget %v", limit)
			}
		}
	}
}

func TestSQLWordContinuity(t *testing.T) {
	// Declare a neutral lexeme to distinguish interrupted evidence from
	// an adjacent complete dictionary hit.
	scan := argumentContractPlan(t, ragel.SyntaxSQL, ragel.FieldIdentity, map[string]string{"calendar": "interrupted"})

	for _, v := range []struct {
		word string
		ok   bool
	}{
		{"cal/**/endar", true}, {"ca/*theme*/len/**/dar", true}, {"CAL/* */endAR", true},
		{"calendar", false}, {"cal/**/ endar", false}, {"cal /* */endar", false}, {"cal/* * /endar", false},
		{"ca/**/cal/**/endar", false}, {"cal/**/endar extra", false}, {"cal/ */endar", false},
	} {
		for i := 0; i <= len(v.word); i++ {
			facts := scan([]byte(v.word), i)
			hit, known := vecplan.InterruptedOperand(facts), facts.Complete()
			if !known || hit != v.ok {
				t.Errorf("cut %d %q", i, v.word)
				break
			}
		}
	}
}

func TestUnrelatedSQLArguments(t *testing.T) {
	expressions := vecplan.SQLExpressions()
	for _, text := range []string{
		"select employee, salary from payroll where salary > 20", "select 'or' as label", "if (a=b) then red else green",
		"or title=blue", "where page=2", "select count(id) from items", "ORDER BY 1", "select @@counter as num",
		"8\" #", "width \" #", "width\" - -", "key=\"blue\" #", "note /* text */", "text /**/text",
		"or x=y -- data", "100 || 200", "query: account is not null", "archive database daily locally",
	} {
		if expressions.MatchInterruptedSQL([]byte(text)) {
			t.Errorf("accepted %q", text)
		}
	}
}
