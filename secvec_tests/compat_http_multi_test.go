//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"

	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func multiDefaults(t testing.TB) (*secvec.HTTPMultiModel, secvec.HTTPMultiConfig) {
	t.Helper()
	m, err := secvec.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatal(err)
	}
	return m, cfg
}

func TestHTTPMultiModels(t *testing.T) {
	m, cfg := multiDefaults(t)
	if m.Inputs().Width != 248 || cfg.Ranker.Inputs().Width != 88 {
		t.Fatal("bad classifier width")
	}
	var global, local, window bool
	for _, feature := range m.Inputs().Used {
		global = global || feature < 128
		local = local || feature >= 128
		window = window || (feature >= 40 && feature < 48) || (feature >= 176 && feature < 184)
	}
	if !global || !local || !window {
		t.Fatal("model must use global, local and window features")
	}
	readers := []func([]byte) error{
		func(b []byte) error { _, e := secvec.DecodeHTTPParamModel(b); return e },
		func(b []byte) error { _, e := secvec.DecodeHTTPRegionRanker(b); return e },
		func(b []byte) error { _, e := secvec.DecodeHTTPMultiModel(b); return e },
	}
	for i, blob := range [][]byte{httpParamAsset(t), httpForestAsset(t, "rank"), httpForestAsset(t, "multi")} {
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
	if m.Predict(nil) != (secvec.HTTPMultiPrediction{}) || new(secvec.HTTPMultiModel).Predict(new(secvec.HTTPMultiVector)) != (secvec.HTTPMultiPrediction{}) {
		t.Fatal("empty prediction")
	}
}

var globalMeans = [...]int{
	secvec.DimNumericPurity, secvec.DimAlphaIdentPurity, secvec.DimHashLike, secvec.DimB64JWTLike, secvec.DimStructuredLike, secvec.DimNaturalTextLike,
	secvec.DimPayloadLenLog, secvec.DimShannonEntropy, secvec.DimSymbolDensity, secvec.DimURLEncodeDensity, secvec.DimQuoteImbalance, secvec.DimBracketNesting,
}

func TestParamSlotAttack(t *testing.T) {
	check := func(v *secvec.PVec2x) {
		t.Helper()
		var want float32
		for d, x := range v {
			if (24 <= d && d < 40 || 64 <= d && d < 76 ||
				secvec.Dim2xSubOpenRedirect <= d && d <= secvec.Dim2xSubURLAuthorityRisk) && x > want {
				want = x
			}
		}
		if got := v.HTTPParamRisk(); math.Float32bits(got) != math.Float32bits(want) {
			t.Fatalf("risk=%08x, want %08x, input=%v", math.Float32bits(got), math.Float32bits(want), v)
		}
	}
	var v secvec.PVec2x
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
	var got, want secvec.HTTPGlobalVector
	for i := 0; i < 88; i++ {
		var v secvec.PVec2x
		v[i] = float32(i+1) / 100
		var window ragel.SyntaxWindow
		if i%2 == 1 {
			window = ragel.SyntaxWindow{End: 64, Spaces: uint8(i / 2), Quotes: 1, Punctuation: 5}
		}
		got.ObserveField(&v, secvec.LocPath, 0, window)
		for j, x := range v[:88] {
			if j < 40 || j >= 60 {
				want[j] = max(want[j], x)
			}
		}
		for j, c := range [...]uint8{window.Quotes, window.Brackets, window.Escapes, window.Operators, window.Separators, window.Spaces, window.Controls, window.Punctuation} {
			x := float32(c) / 64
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
	r := secvec.HTTPMultiReport{Regions: secvec.HTTPRegionReport{Fields: make([]secvec.HTTPRegion, 2)}}
	r.Regions.Fields[0].Vector[0] = 1
	r.Regions.Fields[1].Vector[0] = .25
	r.Regions.Fields[1].Vector[secvec.DimHTTPParamRepeated] = 1
	r.Regions.Fields[1].Window.Punctuation = 32
	var rDetection secvec.HTTPDetection
	rDetection.Regions = r.Regions
	r.Vector = rDetection.RequestVector(*r.Global())
	if math.Abs(float64(r.Vector[128])-.625) > 1e-6 || r.Vector[128+secvec.DimHTTPParamRepeated] != .5 || r.Vector[183] != .25 {
		t.Fatal("lost a local vector at equal rank")
	}
	alt := secvec.HTTPMultiReport{Regions: r.Regions}
	alt.Regions.Fields[1].Rank = 1
	var altDetection secvec.HTTPDetection
	altDetection.Regions = alt.Regions
	alt.Vector = altDetection.RequestVector(*alt.Global())
	if alt.Vector[128] >= .26 || alt.Vector[128+secvec.DimHTTPParamRepeated] < .99 {
		t.Fatal("rank failed to change pooled evidence")
	}
}

func TestHTTPMultiWorkers(t *testing.T) {
	m, cfg := multiDefaults(t)
	raw := regionCookieRequest(5)
	var w secvec.HTTPRegionWorkspace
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
			var local secvec.HTTPRegionWorkspace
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
