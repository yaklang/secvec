//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func regionTestModel(t testing.TB) *secvec.HTTPParamModel {
	t.Helper()
	model, err := secvec.DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	return model
}

func selectRegions(t testing.TB, input []byte, cfg secvec.HTTPRegionConfig, workspace *secvec.HTTPRegionWorkspace) secvec.HTTPRegionReport {
	t.Helper()
	r, err := secvec.SelectHTTPRegionsInto(input, cfg, workspace)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHTTPRegionsSelectionPreservesContext(t *testing.T) {
	model := regionTestModel(t)
	var full, limited secvec.HTTPRegionWorkspace
	defer full.Close()
	defer limited.Close()
	requests := [][]byte{
		[]byte("POST /login/123?next=%2Fhome&page=1&page=big HTTP/1.1\r\nUser-Agent: Example/1\r\nCookie: sid=abc\r\nContent-Type: application/json\r\n\r\n" + `{"left":{"id":42},"right":{"id":"ok"},"password":"example"}`),
		[]byte("POST /?p=one+two&empty=&mode=red HTTP/1.1\r\nCookie: lang=en; mode=a=b; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\np=3&p=blue&lang=zh-CN"),
		[]byte("GET /?" + strings.Repeat("dupe=120&dupe=blue&x=a%20b&", 9) + "a=end HTTP/1.1\r\nCookie: last=%7B%22u%22%3A1%7D\r\n\r\n"),
	}
	for idx, raw := range requests {
		original := bytes.Clone(raw)
		fd, legacy := secvec.DissectHTTPParamsInto(raw, nil, nil)
		all := selectRegions(t, raw, secvec.HTTPRegionConfig{Model: model}, &full)
		if len(all.Fields) != len(legacy) || len(legacy) < 6 || all.Stats.InputFields != len(all.Fields) || all.Deselected != 0 || all.Refocused != 0 {
			t.Fatalf("request %d: %+v", idx, all.Stats)
		}
		var peaks [5]float32
		for j := range all.Fields {
			f := &all.Fields[j]
			if f.Name != fd.Params[f.Index].Name || f.Location != fd.Params[f.Index].Location || f.Vector != legacy[f.Index] || f.Prediction != model.Predict(&f.Vector) {
				t.Fatalf("request %d: changed field %d (%s)", idx, f.Index, f.Name)
			}
			loc := expectedLocationIndex(f.Location)
			peaks[loc] = max(peaks[loc], f.Rank)
			if j > 0 {
				prev := &all.Fields[j-1]
				if f.Rank > prev.Rank || f.Rank == prev.Rank && f.Index < prev.Index {
					t.Fatalf("bad order %d", j)
				}
			}
		}
		if peaks != all.LocationMax {
			t.Fatal("lost location evidence")
		}
		for _, sel := range []ragel.RegionSelection{
			{MaxK: 1}, {MaxK: 3}, {MinK: 1, MaxK: 8, ExpandAt: .02}, {MinK: 2, MaxK: 4, ExpandAt: 2}, {MaxK: 10, ExpandAt: 2}, {MaxK: math.MaxInt}, {},
		} {
			short := selectRegions(t, raw, secvec.HTTPRegionConfig{Model: model, Selection: sel}, &limited)
			k := len(all.Fields)
			if sel.MaxK != 0 {
				k = min(k, sel.MaxK)
			}
			for k > sel.MinK && all.Fields[k-1].Rank < sel.ExpandAt {
				k--
			}
			if !slices.Equal(short.Fields, all.Fields[:k]) || short.Deselected != len(all.Fields)-k || short.Stats != all.Stats || short.LocationMax != peaks {
				t.Fatalf("K changed selection/context for request %d, %+v", idx, sel)
			}
			if short.SelectionCapped != (k < len(all.Fields) && all.Fields[k].Rank >= sel.ExpandAt) {
				t.Fatal("selection saturation differs from sorted reference")
			}
			if k < len(all.Fields) && short.MaxDeselected != all.Fields[k].Rank {
				t.Fatal("missing maximum dropped rank")
			}
		}
		vectors := selectRegions(t, raw, secvec.HTTPRegionConfig{}, &limited)
		for i := range vectors.Fields {
			if vectors.Fields[i].Prediction != (secvec.HTTPParamPrediction{}) || vectors.Fields[i].Vector != all.Fields[i].Vector {
				t.Fatal("stale prediction or changed vector")
			}
		}
		if !bytes.Equal(raw, original) {
			t.Fatal("input overwritten")
		}
	}
}

func TestHTTPRegionsDynamicAndLateValue(t *testing.T) {
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	cfg := secvec.HTTPRegionConfig{Selection: ragel.RegionSelection{MinK: 2, MaxK: 8, ExpandAt: .01}}
	raw := []byte("GET / HTTP/1.1\r\nCookie: " + strings.Repeat("id=234; ", 90) + "a=hello\r\n\r\n")
	plain := selectRegions(t, raw, cfg, &w)
	if len(plain.Fields) != 2 {
		t.Fatalf("unexpected base K=%d", len(plain.Fields))
	}
	raw = []byte("GET / HTTP/1.1\r\nCookie: " + strings.Repeat("id=234; ", 90) + strings.Repeat("p=ab\"; ", 5) + "a=hello\r\n\r\n")
	expanded := selectRegions(t, raw, cfg, &w)
	if expanded.SelectionCapped || len(expanded.Fields) != 5 || expanded.Fields[0].Index != 90 || expanded.LocationMax[expectedLocationIndex(secvec.LocCookie)] < .01 {
		t.Fatalf("late values not ranked, K=%d, peak=%v", len(expanded.Fields), expanded.LocationMax)
	}
}

func TestHTTPRegionsCookieValueAndSaturation(t *testing.T) {
	raw := []byte("GET / HTTP/1.1\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nCookie: theme=abc%20def; session=abc%20def; lang=it\r\n\r\n")
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	got := selectRegions(t, raw, secvec.HTTPRegionConfig{}, &w)
	if len(got.Fields) != 3 {
		t.Fatalf("expected only cookies, got %d fields", len(got.Fields))
	}
	var byIndex [3]*secvec.HTTPParamVector
	for i := range got.Fields {
		f := &got.Fields[i]
		if f.Location != secvec.LocCookie {
			t.Fatalf("unexpected location %s", f.Location)
		}
		byIndex[f.Index] = &f.Vector
	}
	if !slices.Equal(byIndex[0][:88], byIndex[1][:88]) || byIndex[1].Role() != secvec.HTTPRoleToken || byIndex[0].Role() == secvec.HTTPRoleToken {
		t.Fatal("cookie keys must affect role separately from value morphology")
	}
	cfg := secvec.HTTPRegionConfig{Selection: ragel.RegionSelection{MinK: 1, MaxK: 2, ExpandAt: .01}}
	crowded := []byte("GET / HTTP/1.1\r\nCookie: " + strings.Repeat("a=ab\"; ", 18) + "z=ok\r\n\r\n")
	got = selectRegions(t, crowded, cfg, &w)
	if got.Stats.Incomplete || !got.SelectionCapped || got.Deselected != 17 || got.MaxDeselected < cfg.Selection.ExpandAt {
		t.Fatal("missed candidate saturation")
	}
}

func TestHTTPRegionsCoverageAndErrors(t *testing.T) {
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for _, cfg := range []secvec.HTTPRegionConfig{
		{Limits: ragel.RegionLimits{MaxBytes: -1}},
		{Limits: ragel.RegionLimits{MaxRegions: -1}},
		{Selection: ragel.RegionSelection{MinK: 8, MaxK: 4}},
		{Selection: ragel.RegionSelection{ExpandAt: float32(math.NaN())}},
	} {
		if _, err := secvec.SelectHTTPRegionsInto(nil, cfg, &w); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
	if _, err := secvec.SelectHTTPRegionsInto(nil, secvec.HTTPRegionConfig{}, nil); err == nil {
		t.Fatal("nil workspace")
	}
	for _, raw := range [][]byte{
		[]byte("GET /?q=" + strings.Repeat("a", expectedRegionDecodeLimit+1) + " HTTP/1.1\r\n\r\n"),
		[]byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"x":42`),
	} {
		x := selectRegions(t, raw, secvec.HTTPRegionConfig{}, &w)
		if len(x.Fields) != 1 || !x.Stats.Incomplete || x.Fields[0].Vector[secvec.DimHTTPParamIncomplete] != 1 {
			t.Fatalf("missing incomplete field: %+v", x.Stats)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := selectRegions(t, []byte("GET /?ok=1 HTTP/1.1\r\n\r\n"), secvec.HTTPRegionConfig{}, &w)
	if got.Stats.Incomplete || len(got.Fields) != 1 || got.Fields[0].Name != "ok" {
		t.Fatal("reuse after Close")
	}
}

func TestHTTPRegionsRefocusOptIn(t *testing.T) {
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if err := w.SetContentMode(secvec.ContentDetailed); err != nil {
		t.Fatal(err)
	}
	var full secvec.ContentProfile
	raw := []byte("GET /?q=" + strings.Repeat("a", 400) + "%3Cscript%3Ealert(1)%3C%2Fscript%3E" + strings.Repeat("b", 100) + " HTTP/1.1\r\n\r\n")
	for _, opt := range []bool{false, true, false} {
		got := selectRegions(t, raw, secvec.HTTPRegionConfig{Refocus: opt}, &w)
		if len(got.Fields) != 1 || got.Stats.BatchedFields != 1 || got.Stats.PayloadBatches != 1 || got.Stats.ScalarFields != 0 || (got.Refocused == 1) != opt {
			t.Fatalf("refocus=%v: %d %+v", opt, got.Refocused, got.Stats)
		}
		profile, ok := w.RegionContent(0)
		if !ok || profile.Bytes < 500 || full.Bytes != 0 && full != profile {
			t.Fatal("profile was replaced with the focused window")
		}
		full = profile
	}
}

func regionCookieRequest(n int) []byte {
	var b bytes.Buffer
	b.WriteString("GET /shop HTTP/1.1\r\nHost: app.test\r\nCookie: ")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "v%03d=%%7B%%22id%%22%%3A%%22%08d%%22%%2C%%22tab%%22%%3A2%%7D", i, i)
	}
	b.WriteString("\r\n\r\n")
	return b.Bytes()
}

func TestHTTPRegionsWorkerReuse(t *testing.T) {
	raw := regionCookieRequest(5)
	cfg := secvec.HTTPRegionConfig{Model: regionTestModel(t), Selection: ragel.RegionSelection{MaxK: 3}}
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			for j := 0; j < 30; j++ {
				x := selectRegions(t, raw, cfg, &w)
				if len(x.Fields) != 3 || x.Stats.InputFields != 5 || x.Stats.BatchedFields != 5 || x.Stats.PayloadBatches != 1 || x.Fields[0].Prediction.Score == 0 {
					t.Fatalf("unexpected result %+v", x.Stats)
				}
			}
		})
	}
}

func TestHTTPRegionsReuseAllocs(t *testing.T) {
	raw := regionCookieRequest(5)
	cfg := secvec.HTTPRegionConfig{Model: regionTestModel(t), Selection: ragel.RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .05}}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	run := func() {
		if _, err := secvec.SelectHTTPRegionsInto(raw, cfg, &w); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if a := testing.AllocsPerRun(50, run); a != 0 {
		t.Fatalf("warm worker used %g allocations", a)
	}
}

var regionBenchmarkHit bool

func BenchmarkHTTPRegions(b *testing.B) {
	model := regionTestModel(b)
	for _, n := range []int{5, 24, 64, 128} {
		raw := regionCookieRequest(n)
		for _, mode := range []string{"LegacyAll", "All", "Fixed4", "Adaptive"} {
			b.Run(fmt.Sprintf("N%d/%s", n, mode), func(b *testing.B) {
				cfg := secvec.HTTPRegionConfig{Model: model}
				switch mode {
				case "Fixed4":
					cfg.Selection = ragel.RegionSelection{MaxK: 4}
				case "Adaptive":
					cfg.Selection = ragel.RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .05}
				}
				var old secvec.FlowWorkspace
				var w secvec.HTTPRegionWorkspace
				defer w.Close()
				run := func() {
					if mode == "LegacyAll" {
						_, vs := secvec.DissectHTTPParamsInto(raw, nil, &old)
						for j := range vs {
							regionBenchmarkHit = model.Predict(&vs[j]).IsAttack
						}
						return
					}
					result, err := secvec.SelectHTTPRegionsInto(raw, cfg, &w)
					if err != nil || result.Stats.InputFields != n {
						b.Fatalf("bench scan: %v %+v", err, result.Stats)
					}
					regionBenchmarkHit = result.Fields[0].Prediction.IsAttack
				}
				run()
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					run()
				}
			})
		}
	}
}

func TestHTTPRegionHeaderNames(t *testing.T) {
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	const headers = "Accept-Charset: utf-8\r\nX-Item: Blue\r\nX-Note: Green\r\nx-item: Red\r\nSec-CH-UA-Platform: \"Linux\"\r\n"
	raw := []byte("GET /?label=hot+tea HTTP/1.1\r\n" + headers + "\r\n")
	want := [...]string{"label", "accept-charset", "x-item", "x-note", "x-item", "sec-ch-ua-platform"}
	run := func() {
		report, err := secvec.SelectHTTPRegionsInto(raw, secvec.HTTPRegionConfig{}, &w)
		if err != nil || report.Stats.Incomplete || len(report.Fields) != len(want) {
			t.Fatalf("mixed headers: %v fields %d, incomplete=%t", err, len(report.Fields), report.Stats.Incomplete)
		}
		for _, f := range report.Fields {
			if f.Name != want[f.Index] {
				t.Fatalf("field %d got %q want %q", f.Index, f.Name, want[f.Index])
			}
		}
	}
	run()
	if a := testing.AllocsPerRun(50, run); a != 0 {
		t.Fatalf("warm headers used %g allocations", a)
	}

	// Force both the batch arena and the lowercase stack buffer to spill.
	var lines strings.Builder
	lines.WriteString("GET / HTTP/1.1\r\n")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&lines, "X-%s-%03d: field\r\n", strings.Repeat("Q", i+1), i)
	}
	lines.WriteString("\r\n")
	spill := selectRegions(t, []byte(lines.String()), secvec.HTTPRegionConfig{}, &w)
	if len(spill.Fields) != 100 || spill.Stats.Incomplete {
		t.Fatalf("large headers: %+v", spill.Stats)
	}
	for _, f := range spill.Fields {
		want := fmt.Sprintf("x-%s-%03d", strings.Repeat("q", f.Index+1), f.Index)
		if f.Name != want {
			t.Fatalf("field %d got %q want %q", f.Index, f.Name, want)
		}
	}
	run()
}

func TestHTTPMultipartFieldOwnership(t *testing.T) {
	body := "--demo\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\nblue\r\n" +
		"--demo\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{\"city\":\"Shanghai\"}\r\n--demo--\r\n"
	raw := []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=demo\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	owned := secvec.DissectHTTP(raw, nil, secvec.FlowMeta{})
	var w secvec.HTTPRegionWorkspace
	report := selectRegions(t, raw, secvec.HTTPRegionConfig{}, &w)
	if len(report.Fields) != 2 || len(owned.Params) != 2 || report.Stats.Incomplete {
		t.Fatalf("multipart fields: %+v, owned %d", report.Stats, len(owned.Params))
	}
	for _, f := range report.Fields {
		if f.Name != owned.Params[f.Index].Name || f.Location != secvec.LocBody {
			t.Fatalf("multipart field %d: %q", f.Index, f.Name)
		}
	}
	w.Close()
	clear(raw)
	if owned.Params[0].Name != "label" || owned.Params[0].Value != "blue" || owned.Params[1].Name != "city" || owned.Params[1].Value != "Shanghai" {
		t.Fatal("owned dissection retained a borrowed multipart or JSON field")
	}
}

func TestHTTPFastScalarSecurityBoundaries(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()

	mustScanPayloads := []string{
		"127.0.0.1",
		"a127.0.0.1",
		"169.254.169.254",
		"100.100.100.200",
		"0177.0.0.1",
		"id_2130706433_extended_token",
		"id_2852039166_extended_token",
		"id_017700000001_extended_token",
		"0x7f000001",
		"aced0005737200116a6176612e6c616e672e496e7465676572",
		"rO0ABXNyABFqYXZhLmxhbmcuSW50ZWdlcg",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg",
		"U0VMRUNUIDEgRlJPTSB1c2VycyBXSEVSRSBpZD0x",
		"java.lang.Runtime",
		"org.apache.commons.collections.functors.InvokerTransformer",
		"check.oastify.com",
		"shell.php",
		"win.ini",
		"foo--bar_extended_token_24b",
	}
	for _, p := range mustScanPayloads {
		raw := []byte("GET /api?k=" + p + " HTTP/1.1\r\nHost: example.test\r\nCookie: c=" + p + "\r\n\r\n")
		r, err := d.DetectInto(raw, cfg, nil, &w)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if r.Regions.Stats.BatchedFields < 2 {
			t.Fatalf("expected %q to reach RegionScanner on both query and cookie, got BatchedFields=%d", p, r.Regions.Stats.BatchedFields)
		}
	}
}

// Different transport modes can share a program but not a field state.
// A custom budget must not change the next standard execution, including
// the retained evidence and the selected fields of the worker.
func TestHTTPRegionProfileSwitch(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET /products?filter=green%20tea+leaves&lang=en&q=%5Bblue%5D HTTP/1.1\r\nHost: example.invalid\r\nCookie: color=green%20tea+leaves; choice=%5Bblue%5D\r\n\r\n")
	for _, budget := range []int{0, 11, 0, 512, 0} {
		for _, disable := range []bool{false, true, false} {
			c := cfg
			c.MaxDecodeBytes = budget
			c.DisableWindows = disable
			before := w.FieldPlanProfiles()
			got, err := d.DetectInto(raw, c, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			if budget != 0 && w.FieldPlanProfiles() != before {
				t.Fatal("custom budget entered standard program")
			}
			ref := new(secvec.HTTPRegionWorkspace)
			want, err := d.DetectInto(raw, c, nil, ref)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("profile leaked across requests (budget %d, windows %t, err %v)", budget, !disable, err)
			}
			if err = ref.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w.FieldPlanProfiles() == [8]secvec.HTTPFieldPlanProfile{} {
		t.Fatal("no standard field profiles used")
	}
}

func TestHTTPPostPushZeroRawSlices(t *testing.T) {
	wsType := reflect.TypeOf(secvec.HTTPRegionWorkspace{})
	for _, retired := range []string{"visit", "receive", "demand"} {
		if _, ok := wsType.FieldByName(retired); ok {
			t.Fatalf("HTTPRegionWorkspace retained legacy callback field %q", retired)
		}
	}

	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()

	reqWithBody := func(head, body string) []byte {
		return []byte(fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s", head, len(body), body))
	}

	cases := []struct {
		name      string
		raw       []byte
		wantAlert bool
	}{
		{
			name: "benign_json_and_cookies",
			raw: reqWithBody(
				"POST /api/items?page=2&sort=name HTTP/1.1\r\nHost: shop.example.invalid\r\nCookie: sid=abc123def456; pref=compact\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/json\r\n",
				`{"query":"books","filter":"category = \"fiction\""}`,
			),
			wantAlert: false,
		},
		{
			name: "form_encoded_sqli",
			raw: reqWithBody(
				"POST /api/search?lang=en HTTP/1.1\r\nHost: shop.example.invalid\r\nCookie: locale=en_US\r\nContent-Type: application/x-www-form-urlencoded\r\n",
				`q=1%27%20UNION%20SELECT%201%2Cversion%28%29--`,
			),
			wantAlert: true,
		},
		{
			name: "json_escaped_xss",
			raw: reqWithBody(
				"POST /api/profile HTTP/1.1\r\nHost: shop.example.invalid\r\nContent-Type: application/json\r\n",
				`{"bio":"\u003cscript\u003ealert(1)\u003c/script\u003e"}`,
			),
			wantAlert: true,
		},
	}

	for _, tc := range cases {
		r, err := d.DetectInto(tc.raw, cfg, nil, &w)
		if err != nil {
			t.Fatalf("%s: DetectInto error: %v", tc.name, err)
		}
		if r.Alert != tc.wantAlert {
			t.Fatalf("%s: alert=%v, want %v (attr=%+v)", tc.name, r.Alert, tc.wantAlert, r.Attribution)
		}
		if r.Regions.Stats.InputFields == 0 || r.Regions.Stats.BatchedFields == 0 {
			t.Fatalf("%s: expected non-zero region stats, got %+v", tc.name, r.Regions.Stats)
		}
	}
}
