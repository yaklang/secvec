//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPFieldProofIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	run := func(raw string) secvec.HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(raw), cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatalf("err=%v incomplete=%v", err, r.Incomplete)
		}
		return r
	}
	get := func(query string) secvec.HTTPFilterResult {
		return run("GET /sample?" + query + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
	}
	for _, v := range []string{"sh -c pwd", "sh  -c 'pwd'"} {
		q := "entry=" + url.QueryEscape(v)
		body, _ := json.Marshal(map[string]string{"entry": v})
		for _, r := range []secvec.HTTPFilterResult{
			get(q),
			run(fmt.Sprintf("POST /sample HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(q), q)),
			run(fmt.Sprintf("POST /sample HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)),
		} {
			if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCommand {
				t.Errorf("missing command %q, %+v", v, r.Evidence)
			}
		}
	}
	if r := get("entry=sh+-c&label=pwd"); r.Evidence.Kind == secvec.HTTPBehaviorCommand {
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
		if r := get("entry=" + url.QueryEscape(v)); r.Resolution == secvec.HTTPResolvedReportQuery {
			t.Errorf("comment treated as whitespace %q", gap)
		}
	}
}
