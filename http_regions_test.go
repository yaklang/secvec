//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func regionTestModel(t testing.TB) *HTTPParamModel {
	t.Helper()
	model, err := DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	return model
}

func TestRegionGroupCollisions(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	// Identical bucket, different locations, parents and scopes. Alternate
	// shapes and observe slots out of order as scalar and batched scans do.
	for _, n := range []int{64, 1, 63, 65, 1024, 1025, 8192, 65, 32, 0, 64} {
		refs := make([]httpParamRef, n)
		w.frame.batch.slots = refs
		want := httpParamViews{fields: make([]httpFieldMeta, n), groups: make(map[httpGroup]httpGroupStats)}
		w.views.fields = make([]httpFieldMeta, n)
		w.prepareGroups(refs)
		if (w.views.short != nil) != (n <= httpShortGroupLimit) {
			t.Fatal("unexpected storage for field count", n)
		}
		var observed, reference httpFieldTotals
		for i := n - 1; i >= 0; i-- {
			j := i % 32
			loc := []ParamLocation{LocQuery, LocCookie}[j%2]
			key := fmt.Sprintf("a%02dz", j/8)
			m := httpFieldMeta{parent: uint64(j/2%2) << 32, scope: j / 4 % 2 * 64, identifier: i%13 == 0, truncated: i%5 == 0}
			refs[i] = httpParamRef{loc: loc, name: key}
			w.views.fields[i], want.fields[i] = m, m
			if m.identifier {
				observed.identifiers++
				reference.identifiers++
				continue
			}
			var v PVec2x
			v[DimNumericPurity+i/32%2] = 1
			observed.observe(&w.views, i, loc, key, &v, .25)
			reference.observe(&want, i, loc, key, &v, .25)
		}
		if observed != reference || observed.groups != len(want.groups) {
			t.Fatalf("n=%d, expected %+v, got %+v", n, reference, observed)
		}
		for i, f := range refs {
			p := ParamSlot{Location: f.loc, Name: f.name}
			var a, b HTTPParamVector
			var hb [40]float32
			var route httpTokenSketch
			count := httpFieldCount(n - observed.identifiers)
			observed.finish(&w.views, i, &p, &hb, &w.frame.batch, &route, count, &a)
			reference.finish(&want, i, &p, &hb, &w.frame.batch, &route, count, &b)
			if a != b {
				t.Fatalf("n=%d i=%d, grouping changed field vector", n, i)
			}
		}
		w.releaseInput()
		if w.views.short != nil || w.short.refs != nil || len(w.views.groups) != 0 ||
			w.views.index.refs != nil || w.views.index.rows != nil {
			t.Fatal("input retained after release")
		}
	}
}

func TestRegionGroupIndexSpill(t *testing.T) {
	const keys = 2 * httpGroupChainLimit
	const n = 3 * keys
	var w HTTPRegionWorkspace
	defer w.Close()
	refs := make([]httpParamRef, n)
	w.views.fields = make([]httpFieldMeta, n)
	for pass := 0; pass < 3; pass++ {
		w.frame.batch.slots = refs
		w.prepareGroups(refs)
		ref := httpParamViews{fields: make([]httpFieldMeta, n), groups: make(map[httpGroup]httpGroupStats)}
		var got, want httpFieldTotals
		for k := 0; k < n; k++ {
			// Use the same name and equal scope and parent to force
			// one bucket. The three visits to each group are a name
			// followed by two values of different types.
			i := (k*5 + pass) % n
			id := k%keys + 1
			m := httpFieldMeta{scope: id, parent: uint64(id), identifier: k < keys}
			f := httpParamRef{name: "shared", loc: []ParamLocation{LocQuery, LocCookie}[id%2]}
			refs[i], w.views.fields[i], ref.fields[i] = f, m, m
			if m.identifier {
				got.identifiers++
				want.identifiers++
				continue
			}
			var v PVec2x
			v[DimNumericPurity+k/keys-1] = 1
			got.observe(&w.views, i, f.loc, f.name, &v, .25)
			want.observe(&ref, i, f.loc, f.name, &v, .25)
		}
		if got != want || got.groups != keys || !got.typeConflict || len(w.views.groups) != keys-httpGroupChainLimit {
			t.Fatalf("pass %d totals %+v, reference %+v, spilled %d", pass, got, want, len(w.views.groups))
		}
		for i, f := range refs {
			var a, b HTTPParamVector
			var hb [40]float32
			var route httpTokenSketch
			slot := ParamSlot{Location: f.loc, Name: f.name}
			got.finish(&w.views, i, &slot, &hb, &w.frame.batch, &route, .5, &a)
			want.finish(&ref, i, &slot, &hb, &w.frame.batch, &route, .5, &b)
			if a != b || a[DimHTTPParamRepeatedTypeConflict] != 1 {
				t.Fatalf("pass %d field %d changed peer features", pass, i)
			}
		}
		w.releaseInput()
		if len(w.views.groups) != 0 || w.views.index.refs != nil || w.views.index.rows != nil {
			t.Fatal("group references retained")
		}
		for _, row := range w.mediumGroups[:n] {
			if row != (httpGroupRow{}) {
				t.Fatal("stale group index")
			}
		}
	}
}

func selectRegions(t testing.TB, input []byte, cfg HTTPRegionConfig, workspace *HTTPRegionWorkspace) HTTPRegionReport {
	t.Helper()
	r, err := SelectHTTPRegionsInto(input, cfg, workspace)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHTTPRegionsSelectionPreservesContext(t *testing.T) {
	model := regionTestModel(t)
	var full, limited HTTPRegionWorkspace
	defer full.Close()
	defer limited.Close()
	requests := [][]byte{
		[]byte("POST /login/123?next=%2Fhome&page=1&page=big HTTP/1.1\r\nUser-Agent: Example/1\r\nCookie: sid=abc\r\nContent-Type: application/json\r\n\r\n" + `{"left":{"id":42},"right":{"id":"ok"},"password":"example"}`),
		[]byte("POST /?p=one+two&empty=&mode=red HTTP/1.1\r\nCookie: lang=en; mode=a=b; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\np=3&p=blue&lang=zh-CN"),
		[]byte("GET /?" + strings.Repeat("dupe=120&dupe=blue&x=a%20b&", 9) + "a=end HTTP/1.1\r\nCookie: last=%7B%22u%22%3A1%7D\r\n\r\n"),
	}
	for idx, raw := range requests {
		original := bytes.Clone(raw)
		fd, legacy := DissectHTTPParamsInto(raw, nil, nil)
		all := selectRegions(t, raw, HTTPRegionConfig{Model: model}, &full)
		if len(all.Fields) != len(legacy) || len(legacy) < 6 || all.Stats.InputFields != len(all.Fields) || all.Deselected != 0 || all.Refocused != 0 {
			t.Fatalf("request %d: %+v", idx, all.Stats)
		}
		var peaks [5]float32
		for j := range all.Fields {
			f := &all.Fields[j]
			if f.Name != fd.Params[f.Index].Name || f.Location != fd.Params[f.Index].Location || f.Vector != legacy[f.Index] || f.Prediction != model.Predict(&f.Vector) {
				t.Fatalf("request %d: changed field %d (%s)", idx, f.Index, f.Name)
			}
			loc := locationIndex(f.Location)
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
			short := selectRegions(t, raw, HTTPRegionConfig{Model: model, Selection: sel}, &limited)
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
		vectors := selectRegions(t, raw, HTTPRegionConfig{}, &limited)
		for i := range vectors.Fields {
			if vectors.Fields[i].Prediction != (HTTPParamPrediction{}) || vectors.Fields[i].Vector != all.Fields[i].Vector {
				t.Fatal("stale prediction or changed vector")
			}
		}
		if !bytes.Equal(raw, original) {
			t.Fatal("input overwritten")
		}
	}
}

func TestHTTPRegionsWideAndBudgeted(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	// Cross the old cookie count limit and switch from fast scalars to a
	// partial, batched tail. Equal ranks must be tied by wire order.
	raw := []byte("GET /shop HTTP/1.1\r\nCookie: " + strings.Repeat("x=1; ", 1024) + strings.Repeat("y=a%20b; ", 16) + "z=%22\r\n\r\n")
	cfg := HTTPRegionConfig{Selection: ragel.RegionSelection{MaxK: 4}}
	got := selectRegions(t, raw, cfg, &w)
	if len(got.Fields) != 4 || got.Deselected != 1037 || got.Stats.InputFields != 1041 || got.Stats.BatchedFields != 17 || got.Stats.PayloadBatches != 3 || got.Stats.OmittedFields != 0 || got.Stats.FilteredCookies != 0 || got.Stats.Incomplete || len(w.prefixes) > 4 {
		t.Fatalf("unlimited stats %+v, discarded %d", got.Stats, got.Deselected)
	}
	cfg.Limits.MaxRegions = 256
	got = selectRegions(t, raw, cfg, &w)
	if !got.Stats.Incomplete || got.Stats.InputFields != 256 || got.Stats.OmittedFields != 785 || got.Deselected != 252 || got.Stats.PayloadBytes != 256 {
		t.Fatalf("N not enforced: %+v", got.Stats)
	}
	for j, f := range got.Fields {
		if f.Index != j || f.Vector[DimHTTPParamIncomplete] != 1 {
			t.Fatal("lost tie/coverage indicator")
		}
	}
	cfg.Limits = ragel.RegionLimits{MaxBytes: 4, MaxRegions: 2}
	got = selectRegions(t, []byte("GET /?a=long+value&b=22&c=333&d=44&e= HTTP/1.1\r\n\r\n"), cfg, &w)
	if !got.Stats.Incomplete || got.Stats.InputFields != 2 || got.Stats.OmittedFields != 3 || got.Stats.PayloadBytes != 4 || got.Deselected != 0 || got.Fields[0].Name != "b" || got.Fields[1].Name != "d" {
		t.Fatalf("whole field omission: %+v", got.Stats)
	}
	got = selectRegions(t, nil, HTTPRegionConfig{}, &w)
	if got.Stats != (HTTPScanStats{}) || len(got.Fields) != 0 || got.Deselected != 0 || got.LocationMax != ([5]float32{}) {
		t.Fatal("state leaked to empty input")
	}
	if len(w.frame.batch.slots) > 0 || len(w.views.groups) > 0 || w.embed.sc != nil {
		t.Fatal("borrowed state retained")
	}
}

func TestHTTPRegionsDynamicAndLateValue(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	cfg := HTTPRegionConfig{Selection: ragel.RegionSelection{MinK: 2, MaxK: 8, ExpandAt: .01}}
	raw := []byte("GET / HTTP/1.1\r\nCookie: " + strings.Repeat("id=234; ", 90) + "a=hello\r\n\r\n")
	plain := selectRegions(t, raw, cfg, &w)
	if len(plain.Fields) != 2 {
		t.Fatalf("unexpected base K=%d", len(plain.Fields))
	}
	raw = []byte("GET / HTTP/1.1\r\nCookie: " + strings.Repeat("id=234; ", 90) + strings.Repeat("p=ab\"; ", 5) + "a=hello\r\n\r\n")
	expanded := selectRegions(t, raw, cfg, &w)
	if expanded.SelectionCapped || len(expanded.Fields) != 5 || expanded.Fields[0].Index != 90 || expanded.LocationMax[locationIndex(LocCookie)] < .01 {
		t.Fatalf("late values not ranked, K=%d, peak=%v", len(expanded.Fields), expanded.LocationMax)
	}
}

func TestHTTPRegionsCookieValueAndSaturation(t *testing.T) {
	raw := []byte("GET / HTTP/1.1\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nCookie: theme=abc%20def; session=abc%20def; lang=it\r\n\r\n")
	var w HTTPRegionWorkspace
	defer w.Close()
	got := selectRegions(t, raw, HTTPRegionConfig{}, &w)
	if len(got.Fields) != 3 {
		t.Fatalf("expected only cookies, got %d fields", len(got.Fields))
	}
	var byIndex [3]*HTTPParamVector
	for i := range got.Fields {
		f := &got.Fields[i]
		if f.Location != LocCookie {
			t.Fatalf("unexpected location %s", f.Location)
		}
		byIndex[f.Index] = &f.Vector
	}
	if !slices.Equal(byIndex[0][:88], byIndex[1][:88]) || byIndex[1].Role() != HTTPRoleToken || byIndex[0].Role() == HTTPRoleToken {
		t.Fatal("cookie keys must affect role separately from value morphology")
	}
	cfg := HTTPRegionConfig{Selection: ragel.RegionSelection{MinK: 1, MaxK: 2, ExpandAt: .01}}
	crowded := []byte("GET / HTTP/1.1\r\nCookie: " + strings.Repeat("a=ab\"; ", 18) + "z=ok\r\n\r\n")
	got = selectRegions(t, crowded, cfg, &w)
	if got.Stats.Incomplete || !got.SelectionCapped || got.Deselected != 17 || got.MaxDeselected < cfg.Selection.ExpandAt {
		t.Fatal("missed candidate saturation")
	}
}

func TestHTTPRegionsCoverageAndErrors(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, cfg := range []HTTPRegionConfig{
		{Limits: ragel.RegionLimits{MaxBytes: -1}},
		{Limits: ragel.RegionLimits{MaxRegions: -1}},
		{Selection: ragel.RegionSelection{MinK: 8, MaxK: 4}},
		{Selection: ragel.RegionSelection{ExpandAt: float32(math.NaN())}},
	} {
		if _, err := SelectHTTPRegionsInto(nil, cfg, &w); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
	if _, err := SelectHTTPRegionsInto(nil, HTTPRegionConfig{}, nil); err == nil {
		t.Fatal("nil workspace")
	}
	for _, raw := range [][]byte{
		[]byte("GET /?q=" + strings.Repeat("a", httpRegionDecodeLimit+1) + " HTTP/1.1\r\n\r\n"),
		[]byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"x":42`),
	} {
		x := selectRegions(t, raw, HTTPRegionConfig{}, &w)
		if len(x.Fields) != 1 || !x.Stats.Incomplete || x.Fields[0].Vector[DimHTTPParamIncomplete] != 1 {
			t.Fatalf("missing incomplete field: %+v", x.Stats)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := selectRegions(t, []byte("GET /?ok=1 HTTP/1.1\r\n\r\n"), HTTPRegionConfig{}, &w)
	if got.Stats.Incomplete || len(got.Fields) != 1 || got.Fields[0].Name != "ok" {
		t.Fatal("reuse after Close")
	}
}

func TestHTTPRegionsRefocusOptIn(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	if err := w.SetContentMode(ContentDetailed); err != nil {
		t.Fatal(err)
	}
	var full ContentProfile
	raw := []byte("GET /?q=" + strings.Repeat("a", 400) + "%3Cscript%3Ealert(1)%3C%2Fscript%3E" + strings.Repeat("b", 100) + " HTTP/1.1\r\n\r\n")
	for _, opt := range []bool{false, true, false} {
		got := selectRegions(t, raw, HTTPRegionConfig{Refocus: opt}, &w)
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
	cfg := HTTPRegionConfig{Model: regionTestModel(t), Selection: ragel.RegionSelection{MaxK: 3}}
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var w HTTPRegionWorkspace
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
	cfg := HTTPRegionConfig{Model: regionTestModel(t), Selection: ragel.RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .05}}
	var w HTTPRegionWorkspace
	defer w.Close()
	run := func() {
		if _, err := SelectHTTPRegionsInto(raw, cfg, &w); err != nil {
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
				cfg := HTTPRegionConfig{Model: model}
				switch mode {
				case "Fixed4":
					cfg.Selection = ragel.RegionSelection{MaxK: 4}
				case "Adaptive":
					cfg.Selection = ragel.RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .05}
				}
				var old FlowWorkspace
				var w HTTPRegionWorkspace
				defer w.Close()
				run := func() {
					if mode == "LegacyAll" {
						_, vs := DissectHTTPParamsInto(raw, nil, &old)
						for j := range vs {
							regionBenchmarkHit = model.Predict(&vs[j]).IsAttack
						}
						return
					}
					result, err := SelectHTTPRegionsInto(raw, cfg, &w)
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
	var w HTTPRegionWorkspace
	defer w.Close()
	const headers = "Accept-Charset: utf-8\r\nX-Item: Blue\r\nX-Note: Green\r\nx-item: Red\r\nSec-CH-UA-Platform: \"Linux\"\r\n"
	raw := []byte("GET /?label=hot+tea HTTP/1.1\r\n" + headers + "\r\n")
	want := [...]string{"label", "accept-charset", "x-item", "x-note", "x-item", "sec-ch-ua-platform"}
	run := func() {
		report, err := SelectHTTPRegionsInto(raw, HTTPRegionConfig{}, &w)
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
	spill := selectRegions(t, []byte(lines.String()), HTTPRegionConfig{}, &w)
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
	owned := DissectHTTP(raw, nil, FlowMeta{})
	var w HTTPRegionWorkspace
	report := selectRegions(t, raw, HTTPRegionConfig{}, &w)
	if len(report.Fields) != 2 || len(owned.Params) != 2 || report.Stats.Incomplete {
		t.Fatalf("multipart fields: %+v, owned %d", report.Stats, len(owned.Params))
	}
	for _, f := range report.Fields {
		if f.Name != owned.Params[f.Index].Name || f.Location != LocBody {
			t.Fatalf("multipart field %d: %q", f.Index, f.Name)
		}
	}
	w.Close()
	clear(raw)
	if owned.Params[0].Name != "label" || owned.Params[0].Value != "blue" || owned.Params[1].Name != "city" || owned.Params[1].Value != "Shanghai" {
		t.Fatal("owned dissection retained a borrowed multipart or JSON field")
	}
}

func TestHTTPScalarCandidateBitExact(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := ragel.StreamOptions{
		CollectChainPositions: true,
		EnableSyntaxWindow:    true,
		EnableInlineDecode:    true,
		MaxDecodeBytes:        defaultHTTPScreenDecodeBytes,
		EnableBase64Peek:      true,
		CollectMorphology:     true,
		RoleLUT:               &syntaxRoleLUT,
		EnableWindowEntropy:   true,
		EnableSketch12:        true,
		EnableMorpheme:        true,
		SkipLegacyMaterialize: true,
		SkipSubMachines:       (uint64(1) << e.subs.regexDef) | (uint64(1) << e.subs.configLog) | (uint64(1) << e.subs.regionGrams),
	}
	var w HTTPRegionWorkspace
	w.engine = e
	w.embed.sc = sc

	samples := []struct {
		raw  string
		kind scalarKind
	}{
		{"a", cleanIdent},
		{"v1", cleanIdent},
		{"true", cleanIdent},
		{"false", cleanIdent},
		{"order_item_2026_v2_extended_token", cleanIdent},
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", cleanIdent},
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", cleanIdent},
		{"123456789012345678901234567890", cleanNumber},
		{strings.Repeat("9876543210", 30), cleanNumber},
		{"-", cleanDotTilde},
		{"3370__1719", cleanDotTilde},
		{"2024-10-11", cleanDotTilde},
		{"v2.0.81", cleanDotTilde},
		{"0.0.475", cleanDotTilde},
		{"461843.4575487955", cleanDotTilde},
		{"GA1.2.123456789.1700000000", cleanDotTilde},
		{"GS1.1.1728877383.1.1.1728877702.0.0.0", cleanDotTilde},
		{"e99583de-1234-4567-89ab-cdef01234567.1663172133.2.1728584708", cleanDotTilde},
		{"ak~12345~token_987654321", cleanDotTilde},
		{"2024-10-11T18:46:28.788Z", cleanTimestamp},
		{"2024-10-11T18:46:28Z", cleanTimestamp},
		{"2024-10-11T18:46:28-05:00", cleanTimestamp},
	}
	for _, n := range []int{1, 2, 3, 4, 15, 16, 23, 24, 31, 32, 33, 47, 48, 63, 64, 65, 128, 254, 255, 256, 257, 384, 511, 512} {
		var b1, b2 strings.Builder
		const pat1 = "AbCdEf98_76-XyZ1"
		const pat2 = "GA1.2.987654321~v2_"
		for i := 0; i < n; i++ {
			b1.WriteByte(pat1[i%len(pat1)])
			c := pat2[i%len(pat2)]
			if (i == 0 || i == n-1) && (c == '.' || c == '~') {
				c = '9'
			}
			b2.WriteByte(c)
		}
		samples = append(samples,
			struct {
				raw  string
				kind scalarKind
			}{b1.String(), cleanIdent},
		)
		if n >= 3 {
			s2 := b2.String()
			if !strings.ContainsAny(s2, ".~") {
				s2 = s2[:1] + "." + s2[2:]
			}
			samples = append(samples,
				struct {
					raw  string
					kind scalarKind
				}{s2, cleanDotTilde},
			)
		}
	}

	for _, tc := range samples {
		raw := []byte(tc.raw)
		if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
			t.Fatalf("ScanStream(%q): %v", tc.raw, err)
		}
		var want PVec2x
		if !testMorphology(&w, raw, &want, nil, false) {
			t.Fatalf("morphology projection rejected %q (kind=%d)", tc.raw, tc.kind)
		}
		var gotEager, gotDeferred PVec2x
		projectHTTPScalarCandidate(raw, tc.kind, &gotEager, nil)

		var pending pendingSpectrum
		lane := ragel.NewSketchBuffer12(maxPendingRaw)
		if len(raw) <= maxPendingScalar {
			lane.DeferRegionRawSketch12(len(raw))
		} else {
			lane.DeferRegionCompactSketch12(ragel.TrackRaw, len(raw))
		}
		pending.deferred = lane.View()
		projectHTTPScalarCandidate(raw, tc.kind, &gotDeferred, &pending)
		if pending.n != 0 {
			pending.finish(&gotDeferred, nil)
		}

		for d := 0; d < Dim2xHasHTTPCtx; d++ {
			if math.Float32bits(gotEager[d]) != math.Float32bits(want[d]) {
				t.Fatalf("len=%d kind=%d %q eager dim %d got %g (0x%08x) want %g (0x%08x)",
					len(raw), tc.kind, tc.raw, d, gotEager[d], math.Float32bits(gotEager[d]), want[d], math.Float32bits(want[d]))
			}
			if math.Float32bits(gotDeferred[d]) != math.Float32bits(want[d]) {
				t.Fatalf("len=%d kind=%d %q deferred dim %d got %g (0x%08x) want %g (0x%08x)",
					len(raw), tc.kind, tc.raw, d, gotDeferred[d], math.Float32bits(gotDeferred[d]), want[d], math.Float32bits(want[d]))
			}
		}
		gotWin := httpScalarSyntaxWindow(raw, gotEager[DimSymbolDensity] != 0)
		if gotWin != sc.Stats.SyntaxWindow {
			t.Fatalf("len=%d kind=%d %q SyntaxWindow got %+v want %+v", len(raw), tc.kind, tc.raw, gotWin, sc.Stats.SyntaxWindow)
		}
	}
}

func TestHTTPFastScalarSecurityBoundaries(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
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
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET /products?filter=green%20tea+leaves&lang=en&q=%5Bblue%5D HTTP/1.1\r\nHost: example.invalid\r\nCookie: color=green%20tea+leaves; choice=%5Bblue%5D\r\n\r\n")
	for _, budget := range []int{0, 11, 0, 512, 0} {
		for _, disable := range []bool{false, true, false} {
			c := cfg
			c.MaxDecodeBytes = budget
			c.DisableWindows = disable
			before := w.fieldPlans
			got, err := d.DetectInto(raw, c, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			if budget != 0 && w.fieldPlans != before {
				t.Fatal("custom budget entered standard program")
			}
			ref := new(HTTPRegionWorkspace)
			want, err := d.DetectInto(raw, c, nil, ref)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("profile leaked across requests (budget %d, windows %t, err %v)", budget, !disable, err)
			}
			if err = ref.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w.fieldPlans == [8]*ragel.RegionPlan{} {
		t.Fatal("no standard field profiles used")
	}
}

func TestHTTPPostPushZeroRawSlices(t *testing.T) {
	wsType := reflect.TypeOf(HTTPRegionWorkspace{})
	for _, retired := range []string{"visit", "receive", "demand"} {
		if _, ok := wsType.FieldByName(retired); ok {
			t.Fatalf("HTTPRegionWorkspace retained legacy callback field %q", retired)
		}
	}

	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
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

