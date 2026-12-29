//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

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
