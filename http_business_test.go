//go:build minirehs_regions

package secvec

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func businessRequest(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func businessQuery(q string) []byte {
	return []byte("GET /api?" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
}

func businessForm(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func businessWorker(t testing.TB) (*HTTPDetector, HTTPMultiConfig) {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg
}

func TestBusinessRelations(t *testing.T) {
	d, cfg := businessWorker(t)
	var active, plain HTTPRegionWorkspace
	defer active.Close()
	defer plain.Close()
	for i, tc := range []struct {
		raw          []byte
		want, absent HTTPBusinessSignals
	}{
		{businessRequest(`{"messages":[{"role":"reader","content":"What is on the shelf?"}]}`), HTTPBusinessMessage, 0},
		{businessRequest(`{"messages":[{"role":"reader"},{"content":"separate"}]}`), 0, HTTPBusinessMessage},
		{businessRequest(`{"role":"user","data":{"content":"text"}}`), 0, HTTPBusinessMessage},
		{businessRequest(`{"items":[{"product_id":73,"quantity":4}]}`), HTTPBusinessOrder, 0},
		{businessRequest(`{"metric":"cpu","value":4,"ts":741}`), HTTPBusinessMetric, HTTPBusinessEvent},
		{businessRequest(`{"query":"query GetItems { items { name } }","operationName":"GetItems"}`), HTTPBusinessOperation, HTTPBusinessSQLRead},
		{businessRequest(`{"query":"select avg(cost) from items"}`), HTTPBusinessSQLRead | HTTPBusinessSQLCompute, HTTPBusinessOperation},
		{businessRequest(`{"query":"select avg(cost)","source":"from items"}`), 0, HTTPBusinessSQLRead | HTTPBusinessSQLCompute},
		{businessRequest(`{"text":"<p>news</p>"}`), HTTPBusinessMarkup, HTTPBusinessEmbeddedCode},
		{businessRequest(`{"filter":{"cost":{"$gt":1}}}`), HTTPBusinessFilterKey, 0},
		{businessQuery("limit=3&q=tea"), HTTPBusinessSearch, 0},
		{businessQuery("client_id=example&grant_type=code"), HTTPBusinessGrant, 0},
		{[]byte("GET /?q=tea HTTP/1.1\r\nHost: example.test\r\nCookie: limit=3\r\n\r\n"), 0, HTTPBusinessSearch},
		{[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nCookie: q=tea; limit=3\r\n\r\n"), HTTPBusinessSearch, 0},
	} {
		got, obs, err := d.DetectBusinessInto(tc.raw, cfg, nil, &active)
		if err != nil || !obs.Complete() || obs.Fields() == 0 || obs.Signals()&tc.want != tc.want || obs.Signals()&tc.absent != 0 {
			t.Errorf("case %d signals=%#x complete=%t fields=%d issues=%#x err=%v", i, obs.Signals(), obs.Complete(), obs.Fields(), got.Regions.CoverageIssues(), err)
		}
		ref, err := d.DetectInto(tc.raw, cfg, nil, &plain)
		if err != nil || !reflect.DeepEqual(got, ref) {
			t.Fatalf("changed decision case %d: %v", i, err)
		}
		var norm float64
		for _, v := range obs.vector {
			norm += float64(v) * float64(v)
		}
		if !(math.Abs(norm-1) < 1e-5) {
			t.Errorf("case %d norm=%f", i, norm)
		}
	}
}

func TestBusinessCollection(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	raw := businessQuery("a=1&b=2&c=3&d=4&q=tea&limit=1")
	cfg.Selection = ragel.RegionSelection{MinK: 1, MaxK: 1, ExpandAt: 2}
	r, a, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || !a.Complete() || a.Signals()&HTTPBusinessSearch == 0 || len(r.Regions.Fields) != 1 || a.Fields() < 6 {
		t.Fatalf("top-k %v complete=%v count=%d retained=%d signals=%#x", err, a.Complete(), a.Fields(), len(r.Regions.Fields), a.Signals())
	}
	cfg.Selection = ragel.RegionSelection{}
	_, b, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || a != b {
		t.Fatalf("observation depends on K: %v", err)
	}
	for _, input := range []HTTPInputState{HTTPInputUnknown, HTTPInputPartial, HTTPInputComplete} {
		_, _, c, e := d.ShadowBusinessInto(raw, cfg, nil, &w, HTTPShadowOptions{Input: input})
		if e != nil || c.Complete() != (input == HTTPInputComplete) {
			t.Errorf("input=%d complete=%t err=%v", input, c.Complete(), e)
		}
	}
	_, empty, err := d.DetectBusinessInto(nil, cfg, nil, &w)
	if err == nil || w.business.active || empty != (HTTPBusinessObservation{}) {
		t.Fatal("stale result after error")
	}
	if _, _, err := d.DetectBusinessInto(raw, cfg, nil, nil); err == nil {
		t.Fatal("missing workspace")
	}
	long := businessRequest("[" + strings.Repeat(`{"role":"reader"},`, 32) + `{"content":"last"}]`)
	_, c, err := d.DetectBusinessInto(long, cfg, nil, &w)
	if err != nil || c.Complete() || c.Gaps() != HTTPBusinessScopeLimit || c.Signals()&HTTPBusinessMessage != 0 {
		t.Fatal("scope limit", err, c.Complete(), c.Signals())
	}
	cfg.Limits.MaxRegions = 1
	_, c, err = d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || c.Complete() || c.Gaps()&HTTPBusinessScanGap == 0 {
		t.Fatal("accepted partial observation", err)
	}
}

func TestBusinessOperation(t *testing.T) {
	d, cfg := businessWorker(t)
	for _, mode := range []HTTPStructureMode{HTTPStructureOff, HTTPStructureAll, HTTPStructureAdaptive} {
		var w, ref HTTPRegionWorkspace
		for _, x := range []*HTTPRegionWorkspace{&w, &ref} {
			defer x.Close()
			if err := x.SetStructureOptions(HTTPStructureOptions{Mode: mode}); err != nil {
				t.Fatal(err)
			}
		}
		for i, tc := range []struct {
			raw             []byte
			match, conflict bool
		}{
			{businessRequest(`{"operationName":"Find","query":"query Find {items {id}}"}`), true, false},
			{businessRequest(`{"query":"query Find {items {id}}","operationName":"Find"}`), true, false},
			{businessRequest(`{"query":"subscription Watch {events {name}}","operationName":"Watch"}`), true, false},
			{businessRequest(`{"query":"queryReturnX Watch {events {name}}","operationName":"Watch"}`), false, false},
			{businessRequest(`{"query":"query\tFind {items}","operationName":"Find"}`), true, false},
			{businessRequest(`{"query":"query Find {items}","operationName":"Find","operationName":null}`), false, true},
			{businessRequest(`{"query":{},"operationName":"Find","query":"query Find {items}"}`), false, true},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"Find","variables":{"id":3}}`), true, false},
			{businessRequest(`{"variables":{"item":"book"},"operationName":"Browse","query":"query Browse($item: String) {items(q: $item) {id}}"}`), true, false},
			{businessRequest(`{"variables":{"n":5,"key":"sample","active":true},"operationName":"Browse","query":"query Browse($key: ID!, $n: Int, $active: Boolean!) { shelf(active: $active, id: $key) { titles(first: $n) { name(key: $key) } } }"}`), true, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Float, $y: Float) { items(a: $y, b: $x) }","variables":{"x":3,"y":2.5}}`), true, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $y: Int!) { items(a: $y, b: $x) }","variables":{"x":3,"y":2.5}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $y: Int!) { items(a: $x, b: $x) }","variables":{"x":3,"y":2}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $x: Int!) { items(a: $x, b: $x) }","variables":{"x":3,"y":2}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $y: Int) { items(a: $y, b: $x) }","variables":{"x":3,"x":2}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $y: Int) { items(a: $y, b: $x) }","variables":{"x":3,"y":null},"y":2}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $y: Int) { items(a: $y, b: $x) }","variables":{"x":3,"y":{"y":2}}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int, $y: Int, $z: Int, $w: Int) { items(a: $x, b: $y, c: $z, d: $w) }","variables":{"x":1,"y":2,"z":3,"w":4}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int) { items(a: $x) }","variables":{"x":-2147483648}}`), true, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Int) { items(a: $x) }","variables":{"x":2147483648}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Boolean) { items(a: $x) }","variables":{"x":"true"}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: String) { items(a: $x) }","variables":{"x":true}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: ID) { items(a: $x) }","variables":{"x":false}}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find($x: Other) { items(a: $x) }","variables":{"x":"stone"}}`), false, false},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"List","variables":{"id":3}}`), false, true},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $x) {name}}","operationName":"Find","variables":{"id":3}}`), false, false},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"Find","variables":{"ID":3}}`), false, false},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"Find","variables":{"id":null}}`), false, false},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"Find","variables":{"id":3,"id":null}}`), false, false},
			{businessRequest(`{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"Find","variables":{"id":3},"variables":null}`), false, false},
			{businessRequest(`[{"query":"query Find($id: ID!) {items(id: $id) {name}}","operationName":"Find"},{"variables":{"id":3}}]`), false, false},
			{businessQuery("query=query%20Find%20%7Bitems%7D&operationName=Find"), true, false},
			{businessQuery("query=query+Find+%7Bitems%7D&operationName=Find"), true, false},
			{businessQuery("query=query%0aFind+%7Bitems%7D&operationName=Find"), true, false},
			{businessRequest(`{"query":"query\r\nFind {\n items {\n id\n }\n}","operationName":"Find"}`), true, false},
			{businessRequest(`{"query":"query Find {items}\nquery List {other}","operationName":"Find"}`), false, false},
			{businessForm("operationName=Find&query=query+Find+%7Bitems%7D"), true, false},
			{businessForm("query=query+Find+%7Bitems%7D&operationName=List"), false, true},
			{businessForm("query=query%2BFind+%7Bitems%7D&operationName=Find"), false, false},
			{businessRequest(`{"query":"query+Find {items}","operationName":"Find"}`), false, false},
			{businessRequest(`{"query":"query%20Find {items}","operationName":"Find"}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query find {items}"}`), false, true},
			{businessRequest(`[{"operationName":"Find"},{"query":"query Find {items}"}]`), false, false},
			{businessRequest(`{"query":"query Find {items}","operationName":"Find","operationName":"List"}`), false, true},
			{businessRequest(`{"operationName":"Find","query":"query Find {items}","query":"query Find {books}"}`), false, true},
			{businessRequest(`[{"query":"query Find {items}","operationName":"Find"},{"query":"query List {books}","operationName":"Show"}]`), false, true},
			{businessRequest(`[{"operationName":"Show","query":"query List {books}"},{"operationName":"Find","query":"query Find {items}"}]`), false, true},
			{businessRequest(`{"operationName":"Find","query":"query Find {items"}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find {items} query List {items}"}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"query Find {}"}`), false, false},
			{businessRequest(`{"operationName":"Find","query":"select * from items"}`), false, false},
			{businessRequest(`{"query":"query OpenShelfWithLongName {items {id}}","operationName":"OpenShelfWithLongName"}`), true, false},
		} {
			r, o, err := d.DetectBusinessInto(tc.raw, cfg, nil, &w)
			baseline, e := d.DetectInto(tc.raw, cfg, nil, &ref)
			if err != nil || e != nil || !reflect.DeepEqual(r, baseline) || w.StructureStats() != ref.StructureStats() {
				t.Fatalf("mode %d case %d detection or structure changed %v %v", mode, i, err, e)
			}
			if !o.complete || (o.Signals()&HTTPBusinessNamedOperation != 0) != tc.match || o.Conflict() != tc.conflict {
				t.Errorf("mode %d case %d signals %#x conflict %t complete %t", mode, i, o.Signals(), o.Conflict(), o.complete)
			}
		}
	}
}

func TestBusinessDuplicateAliases(t *testing.T) {
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	p, err := (*HTTPProfile)(nil).WithBusinessAliases(
		HTTPBusinessAlias{LocBody, "operationKey", "operationName"},
		HTTPBusinessAlias{LocBody, "expression", "query"},
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`,"operationName":null`, `,"expression":{}`, `,"operationKey":""`, ""} {
		raw := businessRequest(`{"expression":"query Find {items}","operationKey":"Find"` + bad + "}")
		_, o, err := d.DetectBusinessInto(raw, cfg, p, &w)
		if err != nil || !o.Complete() || o.Conflict() != (bad != "") || (o.Signals()&HTTPBusinessNamedOperation != 0) != (bad == "") || w.business.variables.aliases != nil {
			t.Errorf("alias conflict %q signals %#x conflict %v error %v", bad, o.Signals(), o.Conflict(), err)
		}
	}
}
