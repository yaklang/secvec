package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestSQLSyntaxFoldBounds(t *testing.T) {
	var b [vecplan.MaxNumericView]byte
	for _, text := range []string{"a\u200b b", "a\u200b", "s\xffee", "a\x00\xfe", "foo\u200b漢", strings.Repeat("Ｓ", vecplan.MaxNumericView/3+1)} {
		if n := vecplan.FoldSyntax([]byte(text), &b, true, nil); n != 0 {
			t.Errorf("unexpected alternate view %q", text)
		}
	}
	for _, n := range []string{"3", "19", "208", "7204"} {
		x := "13 ORDER BY " + n + " DESC"
		if !vecplan.SQLExpressions().MatchInterruptedSQL([]byte(x+" --")) || vecplan.SQLExpressions().MatchInterruptedSQL([]byte(x+" -- more")) {
			t.Errorf("invalid ordinal boundary %s", n)
		}
	}
}

func TestSQLInterruptedStatement(t *testing.T) {
	for _, row := range []struct {
		s    string
		want bool
	}{
		{"code' --", true}, {"code') --", true}, {"code' /*", true},
		{"code' -- next", false}, {"name's file --", false}, {"'label' --", false},
		{"id'; SELECT qty FROM inventory --", true},
		{"id'; SELECT sum(qty) FROM inventory --", true},
		{"id'; SELECT (qty FROM inventory --", false},
		{"id'; SELECT qty FROM 'inventory --", false},
		{"id'; SELECT --", false}, {"id'; SELECTOR name --", false},
		{"id'; see details --", false}, {"id'; SELECT qty FROM inventory", false},
		{"' SELECT qty FROM inventory --", false},
		{"SELECT qty FROM inventory", false}, {"-9 and 23<>8", true}, {"-9<>8", false},
		{"7 ORDER BY IF(4>3,8,9) --", true}, {"ORDER BY IF(4>3,8,9)", false},
		{"7 ORDER BY IF(4>3,8,9)", false}, {"7 ORDER BY IF(4>3,8) --", false},
	} {
		if got := vecplan.SQLExpressions().EvalTransportRoleBytes([]byte(row.s), false) != ragel.SQLRoleNone; got != row.want {
			t.Errorf("%q got %t", row.s, got)
		}
	}
	for _, s := range []string{"Select item From ledger", "SELECT aBcD FROM tEsT", "sElEcT item FROM ledger", "sElEcT item FrOm"} {
		if vecplan.SQLExpressions().MatchMixedQuery([]byte(s)) {
			t.Errorf("partial casing evidence in %q", s)
		}
	}
}
