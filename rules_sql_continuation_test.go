package secvec

import (
	"testing"
)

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
