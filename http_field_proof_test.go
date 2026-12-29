//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestFilteredReadTokens(t *testing.T) {
	for _, s := range []string{
		"SELECT sku, quantity FROM inventory WHERE warehouse=17;",
		"select\nsku,quantity from inventory where warehouse\t= 'North Wing';",
		"select count(*) from inventory where arrived between '2022-05-01' and '2023-05-01';",
		"SELECT sku FROM inventory WHERE quantity >= 28 order by sku asc;",
	} {
		if !isVerifiedORMQueryBytesOpts([]byte(s), true) || isVerifiedORMQueryBytes([]byte(s)) {
			t.Errorf("missing or overbroad read proof for %q", s)
		}
	}
	const prefix = "SELECT sku FROM inventory WHERE "
	for _, s := range []string{"2=2", "true=1", "null=1", "17=quantity", "quantity=7 OR quantity=8",
		"quantity=7 /* note */", "quantity=7 -- note", "quantity=7; SELECT 2",
		"quantity=7 ORDER BY 1", "quantity=7 + 4", "quantity='East''s'", "quantity between 4 and vendor",
		"quantity=(select unit from vendor)", "/*x*/quantity=5"} {
		if isVerifiedORMQueryBytesOpts([]byte(prefix+s+";"), true) {
			t.Errorf("resolved %q", s)
		}
	}
}

func TestNumericSQLFieldViews(t *testing.T) {
	const ordering = "31 ORDER BY 6 DESC"
	check := func(field string, want bool) {
		t.Helper()
		body, err := json.Marshal(field)
		if err != nil {
			t.Fatal(err)
		}
		if got := jsonNumericSQL(body[1 : len(body)-1]); got != want {
			t.Errorf("JSON field %q got %v", field, got)
		}
	}
	check(strings.ReplaceAll(ordering, " ", "\t"), true)
	check(strings.ReplaceAll(ordering, " ", `\x20`), true)
	check(ordering+" units", false)
	check(strings.ReplaceAll(ordering, " ", "\n"), false)
	check(strings.ReplaceAll(ordering, " ", `\x2z`), false)
	check("31 ORDER BY title", false)
	check(strings.Repeat("1", maxNumericView)+ordering, false)
	if jsonNumericSQL([]byte(`31\qORDER BY 6 DESC`)) || peeledNumericSQL([]byte(url.QueryEscape(ordering))) {
		t.Fatal("malformed JSON or implicit second plus decode")
	}
	if !peeledNumericSQL([]byte(strings.ReplaceAll(url.QueryEscape(ordering), "+", "%20"))) ||
		decodedNumericSQL([]byte(ordering), false) {
		t.Fatal("wrong scalar role after transport decoding")
	}
}
