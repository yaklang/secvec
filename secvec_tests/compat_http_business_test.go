//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestBusinessWorker(t *testing.T) {
	cfg := workerConfig(t)
	cfg.RecycleFields = 4
	cfg.HeaderCache = 8
	p := workerPlan(t, cfg)
	ctx := context.Background()
	var w, plain secvec.HTTPWorker
	defer w.Close()
	defer plain.Close()
	small := businessQuery("q=rain&limit=2")
	for i, raw := range [][]byte{small, small, businessRequest(`{"role":"reader","content":"Hello","more":[1,2,3,4]}`), small} {
		for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputUnknown, secvec.HTTPInputPartial} {
			opt := secvec.HTTPShadowOptions{Input: input}
			got, b, err := w.InspectBusiness(ctx, p, raw, opt)
			ref, e := plain.Inspect(ctx, p, raw, opt)
			if err != nil || e != nil || !reflect.DeepEqual(got, ref) || b.Complete() != (input == secvec.HTTPInputComplete) || b.Signals() == 0 || i == 2 && !got.Recycled {
				t.Fatalf("case %d state %d changed=%t signals=%#x complete=%v errors=%v/%v", i, input, !reflect.DeepEqual(got, ref), b.Signals(), b.Complete(), err, e)
			}
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, b, err := w.InspectBusiness(cancelled, p, small, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}); !errors.Is(err, context.Canceled) || b != (secvec.HTTPBusinessObservation{}) {
		t.Fatal("cancelled", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, b, err := w.InspectBusiness(ctx, p, small, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}); !errors.Is(err, secvec.ErrHTTPWorkerClosed) || b != (secvec.HTTPBusinessObservation{}) {
		t.Fatal("closed", err)
	}
}

func businessRequest(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func businessQuery(q string) []byte {
	return []byte("GET /api?" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
}

func businessForm(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func businessWorker(t testing.TB) (*secvec.HTTPDetector, secvec.HTTPMultiConfig) {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg
}

// The extra observer can request token coordinates but cannot change
// scoring, admission, evidence, coverage or a public structure budget.
func FuzzBusinessObservation(f *testing.F) {
	d, cfg := businessWorker(f)
	for _, body := range []string{
		`{"query":"query Get($n: Int) { list(first: $n) }","variables":{"n":3},"operationName":"Get"}`,
		`[{"query":"query List {items}"},{"operationName":"List"}]`,
		`{"role":"writer","content":"book","query":null,"query":{}}`,
		`{"messages":[{"content":[{"text":"Hello there","type":"text"}],"role":"user"},{"role":"assistant","content":"Hi"}]}`,
		`{"messages":[{"role":"user","role":null,"content":[{"type":"text","text":true}]}]}`,
		`{"messages":[{"role":"assistant","content":[{"type":"output_text","text":"Hi"}]}]}`,
		`{"metric":"temp","value":-1.25,"nested":[{"sku":1,"qty":0}]}`,
		`{"variables":{"a":null},"query":"query A($a: ID) { title(id: $a) }","variables":{}}`,
		`{"query":"query List {items}","operationName":`,
	} {
		f.Add(body, false)
		f.Add(body, true)
	}
	f.Fuzz(func(t *testing.T, body string, extra bool) {
		if len(body) > 2048 {
			return
		}
		var plain, observed secvec.HTTPRegionWorkspace
		defer plain.Close()
		defer observed.Close()
		if extra {
			for _, w := range []*secvec.HTTPRegionWorkspace{&plain, &observed} {
				if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll}); err != nil {
					t.Fatal(err)
				}
			}
		}
		raw := businessRequest(body)
		base, e := d.DetectInto(raw, cfg, nil, &plain)
		got, summary, err := d.DetectBusinessInto(raw, cfg, nil, &observed)
		if !reflect.DeepEqual(e, err) || !reflect.DeepEqual(base, got) || plain.StructureStats() != observed.StructureStats() {
			t.Fatal("business observation changed detection")
		}
		if summary.Complete() && (err != nil || got.Incomplete) || summary.Conflict() && summary.Signals()&secvec.HTTPBusinessNamedOperation != 0 {
			t.Fatal("inconsistent business summary")
		}
	})
}

func TestBusinessRelations(t *testing.T) {
	d, cfg := businessWorker(t)
	var active, plain secvec.HTTPRegionWorkspace
	defer active.Close()
	defer plain.Close()
	for i, tc := range []struct {
		raw          []byte
		want, absent secvec.HTTPBusinessSignals
	}{
		{businessRequest(`{"messages":[{"role":"reader","content":"What is on the shelf?"}]}`), secvec.HTTPBusinessMessage, 0},
		{businessRequest(`{"messages":[{"role":"reader"},{"content":"separate"}]}`), 0, secvec.HTTPBusinessMessage},
		{businessRequest(`{"role":"user","data":{"content":"text"}}`), 0, secvec.HTTPBusinessMessage},
		{businessRequest(`{"items":[{"product_id":73,"quantity":4}]}`), secvec.HTTPBusinessOrder, 0},
		{businessRequest(`{"metric":"cpu","value":4,"ts":741}`), secvec.HTTPBusinessMetric, secvec.HTTPBusinessEvent},
		{businessRequest(`{"query":"query GetItems { items { name } }","operationName":"GetItems"}`), secvec.HTTPBusinessOperation, secvec.HTTPBusinessSQLRead},
		{businessRequest(`{"query":"select avg(cost) from items"}`), secvec.HTTPBusinessSQLRead | secvec.HTTPBusinessSQLCompute, secvec.HTTPBusinessOperation},
		{businessRequest(`{"query":"select avg(cost)","source":"from items"}`), 0, secvec.HTTPBusinessSQLRead | secvec.HTTPBusinessSQLCompute},
		{businessRequest(`{"text":"<p>news</p>"}`), secvec.HTTPBusinessMarkup, secvec.HTTPBusinessEmbeddedCode},
		{businessRequest(`{"filter":{"cost":{"$gt":1}}}`), secvec.HTTPBusinessFilterKey, 0},
		{businessQuery("limit=3&q=tea"), secvec.HTTPBusinessSearch, 0},
		{businessQuery("client_id=example&grant_type=code"), secvec.HTTPBusinessGrant, 0},
		{[]byte("GET /?q=tea HTTP/1.1\r\nHost: example.test\r\nCookie: limit=3\r\n\r\n"), 0, secvec.HTTPBusinessSearch},
		{[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nCookie: q=tea; limit=3\r\n\r\n"), secvec.HTTPBusinessSearch, 0},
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
		for _, v := range businessProjection(t, &obs, secvec.BusinessFieldView) {
			norm += float64(v) * float64(v)
		}
		if !(math.Abs(norm-1) < 1e-5) {
			t.Errorf("case %d norm=%f", i, norm)
		}
	}
}

func TestBusinessJSONFrames(t *testing.T) {
	d, cfg := businessWorker(t)
	var w, ref secvec.HTTPRegionWorkspace
	defer w.Close()
	defer ref.Close()
	a, b := []byte(`{"role":"author"}`), []byte(`{"content":"hi"}`)
	joined := []byte(`{"content":"hi","role":"author"}`)
	const media = "\r\nContent-Type: application/json"
	const rpc = "Content-Type: application/grpc+json\r\n"
	for _, tc := range []struct {
		header string
		body   []byte
		want   bool
	}{
		{rpc, append(rpcTestFrame(0, a), rpcTestFrame(0, b)...), false},
		{rpc, rpcTestFrame(0, joined), true},
		{formHeader, formBody(formPart("first", media, a), formPart("second", media, b)), false},
		{formHeader, formBody(formPart("row", media, joined)), true},
	} {
		raw := []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\n%sContent-Length: %d\r\n\r\n%s", tc.header, len(tc.body), tc.body))
		got, o, err := d.DetectBusinessInto(raw, cfg, nil, &w)
		expect, e := d.DetectInto(raw, cfg, nil, &ref)
		if err != nil || e != nil || !reflect.DeepEqual(got, expect) || !o.Complete() || (o.Signals()&secvec.HTTPBusinessMessage != 0) != tc.want || (o.Signals()&secvec.HTTPBusinessRPC != 0) != (tc.header == rpc) {
			t.Errorf("header=%q want=%v signals=%#x issues=%v err=%v/%v", tc.header, tc.want, o.Signals(), got.Regions.CoverageIssues(), err, e)
		}
	}
}

func TestBusinessCollection(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	raw := businessQuery("a=1&b=2&c=3&d=4&q=tea&limit=1")
	cfg.Selection = ragel.RegionSelection{MinK: 1, MaxK: 1, ExpandAt: 2}
	r, a, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || !a.Complete() || a.Signals()&secvec.HTTPBusinessSearch == 0 || len(r.Regions.Fields) != 1 || a.Fields() < 6 {
		t.Fatalf("top-k %v complete=%v count=%d retained=%d signals=%#x", err, a.Complete(), a.Fields(), len(r.Regions.Fields), a.Signals())
	}
	cfg.Selection = ragel.RegionSelection{}
	_, b, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || a != b {
		t.Fatalf("observation depends on K: %v", err)
	}
	for _, input := range []secvec.HTTPInputState{secvec.HTTPInputUnknown, secvec.HTTPInputPartial, secvec.HTTPInputComplete} {
		_, _, c, e := d.ShadowBusinessInto(raw, cfg, nil, &w, secvec.HTTPShadowOptions{Input: input})
		if e != nil || c.Complete() != (input == secvec.HTTPInputComplete) {
			t.Errorf("input=%d complete=%t err=%v", input, c.Complete(), e)
		}
	}
	_, empty, err := d.DetectBusinessInto(nil, cfg, nil, &w)
	if err == nil || w.TraceState().BusinessActive || empty != (secvec.HTTPBusinessObservation{}) {
		t.Fatal("stale result after error")
	}
	if _, _, err := d.DetectBusinessInto(raw, cfg, nil, nil); err == nil {
		t.Fatal("missing workspace")
	}
	long := businessRequest("[" + strings.Repeat(`{"role":"reader"},`, 32) + `{"content":"last"}]`)
	_, c, err := d.DetectBusinessInto(long, cfg, nil, &w)
	if err != nil || c.Complete() || c.Gaps() != secvec.HTTPBusinessScopeLimit || c.Signals()&secvec.HTTPBusinessMessage != 0 {
		t.Fatal("scope limit", err, c.Complete(), c.Signals())
	}
	cfg.Limits.MaxRegions = 1
	_, c, err = d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || c.Complete() || c.Gaps()&secvec.HTTPBusinessScanGap == 0 {
		t.Fatal("accepted partial observation", err)
	}
}

func TestBusinessGaps(t *testing.T) {
	d, cfg := businessWorker(t)
	var w, ref secvec.HTTPRegionWorkspace
	defer w.Close()
	defer ref.Close()
	var zero secvec.HTTPBusinessObservation
	if zero.Gaps() != secvec.HTTPBusinessUnverified {
		t.Fatal("missing observation reported as complete")
	}
	for _, tc := range []struct {
		raw []byte
		gap secvec.HTTPBusinessGap
	}{
		{businessQuery("q=one%C0two%C1end&page=2"), secvec.HTTPBusinessDecodeGap},
		{businessForm(`{"q":"tea","page":2}`), secvec.HTTPBusinessContainerConflict},
		{businessRequest("[" + strings.Repeat(`{"variables":{"n":1}},`, 32) + `{"variables":{"n":2}}]`), secvec.HTTPBusinessVariableLimit},
		{businessQuery("q=flowers&page=2"), 0},
	} {
		plain, e := d.DetectInto(tc.raw, cfg, nil, &ref)
		r, o, err := d.DetectBusinessInto(tc.raw, cfg, nil, &w)
		if e != nil || err != nil || !reflect.DeepEqual(r, plain) {
			t.Fatalf("gap %v changed detection %v %v", tc.gap, e, err)
		}
		_, _, shadow, err := d.ShadowBusinessInto(tc.raw, cfg, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || o.Gaps() != tc.gap || o.Complete() != (tc.gap == 0) || shadow != o {
			t.Errorf("gap %v direct=%v worker=%v complete=%t err=%v", tc.gap, o.Gaps(), shadow.Gaps(), o.Complete(), err)
		}
		_, err = secvec.FitHTTPBusiness([]secvec.HTTPBusinessExample{{Label: "a", Group: "source", Observation: o}}, secvec.HTTPBusinessOptions{})
		if (err != nil) != (tc.gap != 0) {
			t.Errorf("gap %v fitting error %v", tc.gap, err)
		}
	}
}

func TestBusinessOperation(t *testing.T) {
	d, cfg := businessWorker(t)
	for _, mode := range []secvec.HTTPStructureMode{secvec.HTTPStructureOff, secvec.HTTPStructureAll, secvec.HTTPStructureAdaptive} {
		var w, ref secvec.HTTPRegionWorkspace
		for _, x := range []*secvec.HTTPRegionWorkspace{&w, &ref} {
			defer x.Close()
			if err := x.SetStructureOptions(secvec.HTTPStructureOptions{Mode: mode}); err != nil {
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
			if !o.Complete() || (o.Signals()&secvec.HTTPBusinessNamedOperation != 0) != tc.match || o.Conflict() != tc.conflict {
				t.Errorf("mode %d case %d signals %#x conflict %t complete %t", mode, i, o.Signals(), o.Conflict(), o.Complete())
			}
		}
	}
}

func TestBusinessDuplicateAliases(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	p, err := (*secvec.HTTPProfile)(nil).WithBusinessAliases(
		secvec.HTTPBusinessAlias{secvec.LocBody, "operationKey", "operationName"},
		secvec.HTTPBusinessAlias{secvec.LocBody, "expression", "query"},
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`,"operationName":null`, `,"expression":{}`, `,"operationKey":""`, ""} {
		raw := businessRequest(`{"expression":"query Find {items}","operationKey":"Find"` + bad + "}")
		_, o, err := d.DetectBusinessInto(raw, cfg, p, &w)
		if err != nil || !o.Complete() || o.Conflict() != (bad != "") || (o.Signals()&secvec.HTTPBusinessNamedOperation != 0) != (bad == "") || w.TraceState().BusinessAliases {
			t.Errorf("alias conflict %q signals %#x conflict %v error %v", bad, o.Signals(), o.Conflict(), err)
		}
	}
}

func TestBusinessAliases(t *testing.T) {
	keys := []secvec.HTTPBusinessAlias{{secvec.LocBody, "articleRef", "sku"}, {secvec.LocBody, "copies", "quantity"}}
	var base *secvec.HTTPProfile
	profile, err := base.WithBusinessAliases(keys...)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := profile.WithBusinessAliases()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]secvec.HTTPBusinessAlias{
		{keys[0], keys[0]}, {{secvec.LocHeader, "articleRef", "sku"}}, {{secvec.LocBody, "sku", "login"}}, {{secvec.LocQuery, "count", "\n"}}, {{secvec.LocBody, "", "query"}},
	} {
		if _, err := profile.WithBusinessAliases(bad...); err == nil {
			t.Fatal("accepted invalid alias")
		}
	}
	clear(keys)
	d, cfg := businessWorker(t)
	var active, ref secvec.HTTPRegionWorkspace
	defer active.Close()
	defer ref.Close()
	for i, raw := range [][]byte{businessRequest(`{"articleRef":"news","copies":2}`), businessQuery("articleRef=news&copies=2"), businessRequest(`{"ArticleRef":"news","copies":2}`), businessRequest(`[{"articleRef":"news"},{"copies":2}]`)} {
		for _, p := range []*secvec.HTTPProfile{base, profile, removed} {
			got, o, err := d.DetectBusinessInto(raw, cfg, p, &active)
			want, e := d.DetectInto(raw, cfg, nil, &ref)
			if err != nil || e != nil || !reflect.DeepEqual(got, want) || (o.Signals()&secvec.HTTPBusinessOrder != 0) != (i == 0 && p == profile) {
				t.Fatalf("case %d aliased=%v signals=%#x err=%v %v", i, p == profile, o.Signals(), err, e)
			}
		}
	}
}
