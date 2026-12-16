//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func multiDefaults(t testing.TB) (*HTTPMultiModel, HTTPMultiConfig) {
	t.Helper()
	m, err := DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatal(err)
	}
	return m, cfg
}

func TestHTTPMultiModels(t *testing.T) {
	m, cfg := multiDefaults(t)
	if m.width != 248 || cfg.Ranker.width != 88 {
		t.Fatal("bad classifier width")
	}
	var global, local, window bool
	for _, tree := range m.trees {
		for _, n := range tree {
			if n.feature == httpParamLeaf {
				continue
			}
			global = global || n.feature < 128
			local = local || n.feature >= 128
			window = window || (n.feature >= 40 && n.feature < 48) || (n.feature >= 176 && n.feature < 184)
		}
	}
	if !global || !local || !window {
		t.Fatal("model must use global, local and window features")
	}
	readers := []func([]byte) error{
		func(b []byte) error { _, e := DecodeHTTPParamModel(b); return e },
		func(b []byte) error { _, e := DecodeHTTPRegionRanker(b); return e },
		func(b []byte) error { _, e := DecodeHTTPMultiModel(b); return e },
	}
	for i, blob := range [][]byte{embeddedHTTPParam, embeddedHTTPRank, embeddedHTTPMulti} {
		for j, read := range readers {
			if (read(blob) == nil) != (i == j) {
				t.Fatalf("schema alias %d %d", i, j)
			}
		}
		bad := bytes.Clone(blob)
		bad[len(bad)-1] ^= 1
		if readers[i](bad) == nil {
			t.Fatal("checksum ignored")
		}
		body := bad[:len(bad)-sha256.Size]
		binary.LittleEndian.PutUint16(body[8:], uint16(248-i*8))
		digest := sha256.Sum256(body)
		if readers[i](append(body, digest[:]...)) == nil {
			t.Fatal("invalid width")
		}
	}
	if m.Predict(nil) != (HTTPMultiPrediction{}) || new(HTTPMultiModel).Predict(new(HTTPMultiVector)) != (HTTPMultiPrediction{}) {
		t.Fatal("empty prediction")
	}
}

func TestHTTPMultiRegionIdentity(t *testing.T) {
	model, cfg := multiDefaults(t)
	raw := []byte("POST /shop/123?id=1&id=blue&lang=en HTTP/1.1\r\nHost: app.test\r\nCookie: " +
		strings.Repeat("x=ab%20cd; ", 17) + "sid=" + strings.Repeat("a", 192) + "%7B%22k%22%3A%22v%22%7D\r\nContent-Type: application/json\r\n\r\n" + `{"group":{"n":3,"title":"it"},"x":1}`)
	original := bytes.Clone(raw)
	var w, base HTTPRegionWorkspace
	defer w.Close()
	defer base.Close()
	all := cfg
	all.Selection = ragel.RegionSelection{}
	full, e := EmbedHTTPMultiInto(raw, all, &base)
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
		if k == 1 && math.Abs(float64(got.Vector[128+DimHTTPParamRole]-got.Regions.Fields[0].Vector[DimHTTPParamRole])) > 1e-6 {
			t.Fatal("K=1 role distortion")
		}
	}
	disabled := all
	disabled.DisableWindows = true
	off, e := EmbedHTTPMultiInto(raw, disabled, &w)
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

var globalMeans = [...]int{
	DimNumericPurity, DimAlphaIdentPurity, DimHashLike, DimB64JWTLike, DimStructuredLike, DimNaturalTextLike,
	DimPayloadLenLog, DimShannonEntropy, DimSymbolDensity, DimURLEncodeDensity, DimQuoteImbalance, DimBracketNesting,
}

func TestParamSlotAttack(t *testing.T) {
	check := func(v *PVec2x) {
		t.Helper()
		var want float32
		for d, x := range v {
			if (24 <= d && d < 40 || 64 <= d && d < 76 ||
				Dim2xSubOpenRedirect <= d && d <= Dim2xSubURLAuthorityRisk) && x > want {
				want = x
			}
		}
		if got := maxParamSlotAttack(v); math.Float32bits(got) != math.Float32bits(want) {
			t.Fatalf("risk=%08x, want %08x, input=%v", math.Float32bits(got), math.Float32bits(want), v)
		}
	}
	var v PVec2x
	for j := range v {
		for _, b := range []uint32{0, 1, 0x80000000, 0x3f800000, 0x7f800000, 0xff800000, 0x7fc00000, 0x7fa00001} {
			v[j] = math.Float32frombits(b)
			check(&v)
		}
		v[j] = 0
	}
	seed := uint32(1)
	for n := 0; n < 4096; n++ {
		for j := range v {
			seed = seed*1664525 + 1013904223
			v[j] = math.Float32frombits(seed)
		}
		check(&v)
	}
}

func TestHTTPGlobalPeaks(t *testing.T) {
	// Compare every coordinate separately so another positive dimension
	// cannot conceal an omitted range. Alternate with zero-risk windows.
	var got, want HTTPGlobalVector
	for i := 0; i < 88; i++ {
		var v PVec2x
		v[i] = float32(i+1) / 100
		var window ragel.SyntaxWindow
		if i%2 == 1 {
			window = ragel.SyntaxWindow{End: 64, Spaces: uint8(i / 2), Quotes: 1, Punctuation: 5}
		}
		got.observe(&v, LocPath, maxParamSlotAttack(&v), 0, window)
		for j, x := range v[:88] {
			if j < 40 || j >= 60 {
				want[j] = max(want[j], x)
			}
		}
		for j, x := range windowFeatures(window) {
			want[40+j] = max(want[40+j], x)
		}
		for j, dim := range globalMeans {
			want[48+j] += v[dim]
		}
		if !slices.Equal(got[:88], want[:88]) {
			t.Fatalf("global projection diverged at input coordinate %d", i)
		}
	}
}

func TestHTTPMultiPooling(t *testing.T) {
	r := HTTPMultiReport{Regions: HTTPRegionReport{Fields: make([]HTTPRegion, 2)}}
	r.Regions.Fields[0].Vector[0] = 1
	r.Regions.Fields[1].Vector[0] = .25
	r.Regions.Fields[1].Vector[DimHTTPParamRepeated] = 1
	r.Regions.Fields[1].Window.Punctuation = 32
	r.pool()
	if math.Abs(float64(r.Vector[128])-.625) > 1e-6 || r.Vector[128+DimHTTPParamRepeated] != .5 || r.Vector[183] != .25 {
		t.Fatal("lost a local vector at equal rank")
	}
	alt := HTTPMultiReport{Regions: r.Regions}
	alt.Regions.Fields[1].Rank = 1
	alt.pool()
	if alt.Vector[128] >= .26 || alt.Vector[128+DimHTTPParamRepeated] < .99 {
		t.Fatal("rank failed to change pooled evidence")
	}
}

func TestHTTPMultiCoverageAndReuse(t *testing.T) {
	model, cfg := multiDefaults(t)
	var w HTTPRegionWorkspace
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
	if _, e = (*HTTPMultiModel)(nil).AnalyzeInto(raw, cfg, &w); e == nil {
		t.Fatal("accepted missing model")
	}
	if _, e = model.AnalyzeInto(raw, cfg, nil); e == nil {
		t.Fatal("accepted missing worker")
	}
}

func TestHTTPMultiWorkers(t *testing.T) {
	m, cfg := multiDefaults(t)
	raw := regionCookieRequest(5)
	var w HTTPRegionWorkspace
	defer w.Close()
	want, e := m.AnalyzeInto(raw, cfg, &w)
	if e != nil {
		t.Fatal(e)
	}
	if a := testing.AllocsPerRun(50, func() {
		r, e := m.AnalyzeInto(raw, cfg, &w)
		if e != nil || r.Prediction != want.Prediction {
			t.Fatal("inference changed", e)
		}
	}); a != 0 {
		t.Fatalf("allocations in warm worker: %g", a)
	}
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var local HTTPRegionWorkspace
			defer local.Close()
			for n := 0; n < 20; n++ {
				got, e := m.AnalyzeInto(raw, cfg, &local)
				if e != nil || got.Vector != want.Vector || got.Prediction != want.Prediction {
					t.Fatal("concurrent prediction drift")
				}
			}
		})
	}
}
