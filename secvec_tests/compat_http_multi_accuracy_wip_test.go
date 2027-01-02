//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"math"
	"slices"
	"strings"
	"testing"
)

func TestHTTPMultiRegionIdentity(t *testing.T) {
	model, cfg := multiDefaults(t)
	raw := []byte("POST /shop/123?id=1&id=blue&lang=en HTTP/1.1\r\nHost: app.test\r\nCookie: " +
		strings.Repeat("x=ab%20cd; ", 17) + "sid=" + strings.Repeat("a", 192) + "%7B%22k%22%3A%22v%22%7D\r\nContent-Type: application/json\r\n\r\n" + `{"group":{"n":3,"title":"it"},"x":1}`)
	original := bytes.Clone(raw)
	var w, base secvec.HTTPRegionWorkspace
	defer w.Close()
	defer base.Close()
	all := cfg
	all.Selection = ragel.RegionSelection{}
	full, e := secvec.EmbedHTTPMultiInto(raw, all, &base)
	if e != nil {
		t.Fatal(e)
	}
	if g := full.Global(); g[124] != 1 || g[125] != 1 || g[126] == 0 || g[47] <= 0 {
		t.Fatal("missing peer or window evidence")
	}
	if len(full.Regions.Fields) < 20 || full.Regions.Refocused != 0 {
		t.Fatal("unexpected scan")
	}
	found := false
	for _, f := range full.Regions.Fields {
		if f.Name == "sid" {
			found = true
			if f.Window.End <= 192 || f.Window.Escapes == 0 {
				t.Fatal("lost trailing syntax window")
			}
		}
	}
	if !found {
		t.Fatal("missing cookie")
	}
	for _, k := range []int{1, 2, 3, 8, 17, 100} {
		sub := cfg
		sub.Selection = ragel.RegionSelection{MaxK: k}
		got, err := model.AnalyzeInto(raw, sub, &w)
		if err != nil {
			t.Fatal(err)
		}
		want := min(k, len(full.Regions.Fields))
		if !slices.Equal(got.Regions.Fields, full.Regions.Fields[:want]) || *got.Global() != *full.Global() || got.Regions.Stats != full.Regions.Stats || got.Regions.Refocused != 0 {
			t.Fatalf("K=%d changes ranking, global context, window, or scan counts", k)
		}
		if got.Prediction != model.Predict(&got.Vector) {
			t.Fatal("mismatched direct and pooled inference")
		}
		if k == 1 && math.Abs(float64(got.Vector[128+secvec.DimHTTPParamRole]-got.Regions.Fields[0].Vector[secvec.DimHTTPParamRole])) > 1e-6 {
			t.Fatal("K=1 role distortion")
		}
	}
	disabled := all
	disabled.DisableWindows = true
	off, e := secvec.EmbedHTTPMultiInto(raw, disabled, &w)
	if e != nil || off.Regions.Stats != full.Regions.Stats {
		t.Fatal("disabling windows changed scan", e)
	}
	for j, x := range off.Vector {
		if (j >= 40 && j < 48) || (j >= 176 && j < 184) {
			if x != 0 {
				t.Fatal("window leaked into ablation")
			}
		} else if x != full.Vector[j] {
			t.Fatalf("window altered feature %d", j)
		}
	}
	for _, f := range off.Regions.Fields {
		if f.Window != (ragel.SyntaxWindow{}) {
			t.Fatal("window leaked into next request")
		}
	}
	if !bytes.Equal(raw, original) {
		t.Fatal("input changed")
	}
}

func TestHTTPMultiCoverageAndReuse(t *testing.T) {
	model, cfg := multiDefaults(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	raw := []byte("GET /browse?q=shirt&q=blue&page=1 HTTP/1.1\r\nHost: shop.example.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8\r\nIf-None-Match: \"22164965-c0f\"\r\n\r\n")
	first, e := model.AnalyzeInto(raw, cfg, &w)
	if e != nil || first.Incomplete || first.Prediction.IsAttack || first.Prediction.Score <= 0 {
		t.Fatal("ordinary request", e, first.Prediction)
	}
	for _, limit := range []bool{false, true} {
		small := cfg
		if limit {
			small.Limits.MaxRegions = 1
		} else {
			small.Selection = ragel.RegionSelection{MaxK: 1}
		}
		hit, e := model.AnalyzeInto(raw, small, &w)
		if e != nil || !hit.Incomplete || hit.Regions.Stats.Incomplete != limit || hit.Regions.SelectionCapped == limit {
			t.Fatalf("coverage missing %v, %v", limit, e)
		}
	}
	// Reuse must not retain global, window or local evidence.
	empty, e := model.AnalyzeInto([]byte("GET / HTTP/1.1\r\n\r\n"), cfg, &w)
	if e != nil || len(empty.Regions.Fields) != 0 || empty.Incomplete {
		t.Fatal(e, empty.Regions.Stats)
	}
	for _, x := range empty.Vector[128:] {
		if x != 0 {
			t.Fatal("stale local vector")
		}
	}
	again, e := model.AnalyzeInto(raw, cfg, &w)
	if e != nil || again.Vector != first.Vector || again.Prediction != first.Prediction {
		t.Fatal("worker drift")
	}
	if _, e = model.AnalyzeInto(nil, cfg, &w); e == nil {
		t.Fatal("accepted empty input")
	}
	if _, e = (*secvec.HTTPMultiModel)(nil).AnalyzeInto(raw, cfg, &w); e == nil {
		t.Fatal("accepted missing model")
	}
	if _, e = model.AnalyzeInto(raw, cfg, nil); e == nil {
		t.Fatal("accepted missing worker")
	}
}
