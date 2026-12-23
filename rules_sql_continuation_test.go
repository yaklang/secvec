package secvec

import (
	"strings"
	"testing"
)

func TestSQLContinuationRoles(t *testing.T) {
	for _, n := range []string{"4", "121", "00157", "8765432100345"} {
		for _, clause := range []string{
			"LIMIT 17 OFFSET 2", "LIMIT 40, 12", "ORDER BY 8 ASC NULLS LAST",
			"OFFSET 0 ROWS FETCH FIRST 22 ROWS ONLY", "AND public.measurements.size('metric') >= 42",
			"; SELECT metrics.total(3, length('item'))", "; COPY reports TO 'out.csv';",
			"; INSTALL maps; LOAD Maps", "; LOAD DATA INTO catalog.logs FROM FILES(format='csv', paths=['data.csv'])",
			"' #", "'--+", "'-- -",
		} {
			if clause[0] != ';' && clause[0] != '\'' {
				clause = "\t" + clause
			}
			input := n + clause
			if ok, _ := interruptedClause([]byte(input)); !ok {
				t.Errorf("lost complete continuation %q", input)
			}
			for _, suffix := range []string{" more", "(", " -- tail"} {
				if ok, _ := interruptedClause([]byte(input + suffix)); ok {
					t.Errorf("accepted partial continuation %q", input+suffix)
				}
			}
		}
	}
	for _, p := range []string{
		"LIMIT 4 OFFSET 2", "14 LIMIT 5", "item 3 LIMIT 5 OFFSET 4", "5LIMIT 4,1", "7 LIMIT 3OFFSET 1",
		"6 order by 2", "6 order by 2 NULLS", "4 LIMIT 7,8th", "9 order by 3 NULLS NEXT",
		"1; copy text", "1; select rate(2,)", "42; INSTALL maps; LOAD extras", "4; select qty from parts",
		"8 AND prices.tax('apples')", "8 AND rate(7) = 2", "7; COPY a TO 'open", "12; SELECT f(12] ",
		"10 #", "10'", "24 --", "23'-- today", "4.5-2", "34 / 2", "9 DIV 11", strings.Repeat("3", 21) + " LIMIT 7,1",
	} {
		if ok, _ := interruptedClause([]byte(p)); ok {
			t.Errorf("unbound expression %q", p)
		}
	}
}

func TestSQLDocumentPredicates(t *testing.T) {
	for _, good := range []string{
		"row.detail -> 'item' ->> 'kind' <> 'carrot'", "attrs #>> '{0,sku}' IS NOT NULL",
		"item::jsonb ? 'sku'", "item @> '{\"sku\":2}'", "JSON_VALUE(meta, '$.count') > 14",
		"select * from json_table(doc,'$' columns(qty int path '$.count')) as sizes",
	} {
		if !sqlDocumentPredicate([]byte(good)) {
			t.Errorf("missing valid relation %q", good)
		}
		for _, tail := range []string{" extra", ",", "; note"} {
			if sqlDocumentPredicate([]byte(good + tail)) {
				t.Errorf("accepted trailing text %q", good+tail)
			}
		}
	}
	for _, bad := range []string{
		"foo -> bar", "field -> 'value'", "item ->> 'sku' -> 'other' = 2", "item ->> 'open = 'abc'",
		"item ? 'sku'", "item @> 'text'", "item @> '{unclosed'", "row #> 'field' = 1", "row->field == 2",
		"json_value(doc, 'sku') = 4", "json_value(doc, '$.sku')", "order.id = 'value'",
		"select * from json_table('text' doc,'$' columns(qty int path '$.count')) as sizes",
	} {
		if sqlDocumentPredicate([]byte(bad)) {
			t.Errorf("unbound document operation %q", bad)
		}
	}
}

func TestSQLSeparatedKeywords(t *testing.T) {
	for _, sep := range []string{"/**/", "/*gap*/", "\n"} {
		s := "5 u" + sep + "nion sele" + sep + "ct quantity"
		if !splitProjection([]byte(s)) {
			t.Error("missing bound projection", sep)
		}
		for _, v := range []string{s + " footer", strings.Replace(s, sep, " ", 1), strings.Replace(s, sep, "/*open", 1), s + "() more"} {
			if splitProjection([]byte(v)) {
				t.Error("invalid token boundary", v)
			}
		}
	}
	for _, pair := range []struct {
		s    string
		want bool
	}{
		{"32\rAND\r75>13", true}, {"4\ror\n7=8", false}, {"4\r\nor\r\n7=8", false}, {"5 OR\n89=12", false}, {"5\ror\r4=3 qty", false},
	} {
		if carriageReturnPredicate([]byte(pair.s)) != pair.want {
			t.Errorf("wrong separator decision %q", pair.s)
		}
	}
}
