package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestSQLFragmentIsolation(t *testing.T) {
	e := getRulesEngine()
	for _, prog := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, r := range []struct {
			s    string
			want bool
		}{
			{"ＳＥＬＥＣＴ sku FROM inventory", true},
			{"select sku fr\u043em inventory", true},
			{"SELE\u200bCT sku FROM inventory", true},
			{"SELECT\u2028qty\u2029FROM inventory", true},
			{"SELECT сode FROM inventory", false},
			{"SELECT qty FROM inventory", false},
			{"SELECT qty FROM inventоry", false},
			{"SELECT qty FROM invent\u200bory", false},
			{"SELECT qty FROM inventory;", false},
			{"ＳＥＬＥＣＴ qty", false},
			{"ＳＥＬＥＣＴ qty FROM inventory extra", false},
			{"ＳＥＬＥＣＴ 数量 FROM 仓库", false},
			{"SELECT ＡＢＣ FROM catalog", false},
			{"7 ORDER BY 2, 3", false},
			{"ORDER BY 3 DESC", false},
			{"8 LIMIT 10 OFFSET 6", false},
			{"８＋７＝１５", false},
			{"４４／４", false},
			{"Text: ＳＥＬＥＣＴ sku FROM inventory", false},
		} {
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				b := r.s
				if tr == ragel.TrackDecoded {
					b = strings.ReplaceAll(url.QueryEscape(b), "+", "%20")
				}
				if _, err := prog.ScanStream([]byte(b), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				if got := sc.TrackHasFlag(tr, e.flags.sqlFragment); got != r.want {
					t.Errorf("%q on %d got %v norm=%q hits=%d", b, tr, got, sc.NormBytes(), sc.Stats.EvasionUnicodeHits)
				}
				if tr == ragel.TrackDecoded && sc.TrackHasFlag(ragel.TrackRaw, e.flags.sqlFragment) {
					t.Errorf("borrowed decoded input from %q", b)
				}
			}
		}
	}
}

func TestSQLSyntaxFoldBounds(t *testing.T) {
	var b [maxNumericView]byte
	for _, text := range []string{"a\u200b b", "a\u200b", "s\xffee", "a\x00\xfe", "foo\u200b漢", strings.Repeat("Ｓ", maxNumericView/3+1)} {
		if n := foldSQLSyntax([]byte(text), &b); n != 0 {
			t.Errorf("unexpected alternate view %q", text)
		}
	}
	for _, n := range []string{"3", "19", "208", "7204"} {
		x := "13 ORDER BY " + n + " DESC"
		if !secVecSQLExprPlan.MatchInterruptedSQL([]byte(x+" --")) || secVecSQLExprPlan.MatchInterruptedSQL([]byte(x+" -- more")) {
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
		if got := transportedSQL([]byte(row.s), false); got != row.want {
			t.Errorf("%q got %t", row.s, got)
		}
	}
	for _, s := range []string{"Select item From ledger", "SELECT aBcD FROM tEsT", "sElEcT item FROM ledger", "sElEcT item FrOm"} {
		if mixedQuery([]byte(s)) {
			t.Errorf("partial casing evidence in %q", s)
		}
	}
}
