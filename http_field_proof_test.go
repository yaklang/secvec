//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"fmt"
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

func TestHTTPFieldProofIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	run := func(raw string) HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(raw), cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatalf("err=%v incomplete=%v", err, r.Incomplete)
		}
		return r
	}
	get := func(query string) HTTPFilterResult {
		return run("GET /sample?" + query + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
	}
	for _, v := range []string{"sh -c pwd", "sh  -c 'pwd'"} {
		q := "entry=" + url.QueryEscape(v)
		body, _ := json.Marshal(map[string]string{"entry": v})
		for _, r := range []HTTPFilterResult{
			get(q),
			run(fmt.Sprintf("POST /sample HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(q), q)),
			run(fmt.Sprintf("POST /sample HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)),
		} {
			if !r.Alert || r.Evidence.Kind != HTTPBehaviorCommand {
				t.Errorf("missing command %q, %+v", v, r.Evidence)
			}
		}
	}
	if r := get("entry=sh+-c&label=pwd"); r.Evidence.Kind == HTTPBehaviorCommand {
		t.Error("joined sibling fields")
	}
	for _, v := range []string{"SELECT sku, quantity FROM inventory WHERE warehouse=17;",
		"<form action='/catalog' method='get'><input name='search'><button>Search</button></form>"} {
		q := "entry=" + url.QueryEscape(v)
		if r := get(q); r.Alert || r.Review {
			t.Errorf("unresolved field %q, %v", v, r.Attribution)
		}
		for _, other := range []string{"&entry=sh+-c+pwd", "&next=sh+-c+pwd"} {
			if r := get(q + other); !r.Alert || r.Resolution != 0 {
				t.Errorf("masked independent field, %+v", r.Evidence)
			}
		}
	}
	for _, gap := range []string{"/*remark*/", "/**/", " -- note\n"} {
		v := strings.Replace("SELECT sku FROM inventory WHERE warehouse=17;", " WHERE ", " "+gap+" WHERE ", 1)
		if r := get("entry=" + url.QueryEscape(v)); r.Resolution == HTTPResolvedReportQuery {
			t.Errorf("comment treated as whitespace %q", gap)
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
