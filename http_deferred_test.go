//go:build minirehs_regions

package secvec

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestPendingScalarSpectrum(t *testing.T) {
	for _, sample := range []struct {
		s string
		k scalarKind
	}{{"1", cleanNumber}, {"-1", cleanNumber}, {"2234411", cleanNumber},
		{"blue12", cleanIdent}, {"blue_Grass-9", cleanIdent}, {strings.Repeat("f390AA3c", 8), cleanHex}} {
		var want, got PVec2x
		var deferred pendingSpectrum
		projectScalar([]byte(sample.s), sample.k, &want)
		projectScalarCandidate([]byte(sample.s), sample.k, &got, &deferred)
		if len(sample.s) > 1 && (deferred.n == 0 || got == want) {
			t.Fatal("expected deferred transition spectrum", sample.s)
		}
		if deferred.n != 0 {
			deferred.finish(&got, nil)
		}
		for i, x := range want {
			if math.Float32bits(x) != math.Float32bits(got[i]) {
				t.Fatalf("%q dim %d got %v want %v", sample.s, i, got[i], x)
			}
		}
	}
}

// A second selection probe forces complete prefixes on every original
// candidate. The primary heap, pooled vector and all counters must match
// when only the enabled ranker consumes a transition or sketch feature.
func TestDeferredRegionRanker(t *testing.T) {
	_, cfg := multiDefaults(t)
	shared := cfg.Ranker
	var lazy, eager HTTPRegionWorkspace
	defer lazy.Close()
	defer eager.Close()
	probe := HTTPSelectionProbe{Selection: ragel.RegionSelection{MinK: 1, MaxK: 8}, Visit: func(HTTPSelectionSample) {}}
	if err := eager.SetSelectionProbe(&probe); err != nil {
		t.Fatal(err)
	}
	requests := [][]byte{
		[]byte("GET /items?x=book&x=123&y=ab%2Bcd&n=220&z=red+blue&other=5&d=ZW50cnk6IHJlY29yZCAxMjM= HTTP/1.1\r\nCookie: a=green; b=orange\r\n\r\n"),
		[]byte("POST /search HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"kind":"red","ids":[1,11,111],"label":"blue &amp; yellow","size":2244,"price":1.005}`),
		regionCookieRequest(69),
	}
	leaf := func(x float64) httpParamNode { return httpParamNode{feature: httpParamLeaf, value: x} }
	for feature := TransitionDimStart - 2; feature < SketchDimStart+SketchDimCount; feature++ {
		switch feature {
		case TransitionDimStart - 2:
			cfg.Ranker = nil
		case TransitionDimStart - 1:
			cfg.Ranker = shared
		default:
			m := &HTTPRegionRanker{httpForest: httpForest{width: 88, trees: [][]httpParamNode{
				{{feature: uint16(feature), left: 1, right: 2, value: math.Nextafter(.125, 0)}, leaf(-1), leaf(2)},
			}}}
			m.bands = compileRankBands(&m.httpForest)
			m.shallow = compileHTTPBlocks(m.trees, 3)
			var v [88]float32
			if _, ok := m.tryBandRank(v[:], true); ok || len(m.bands) != 1 {
				t.Fatal("ranker accepted an unprojected feature", feature)
			}
			cfg.Ranker = m
		}
		for _, k := range []int{1, 3} {
			cfg.Selection = ragel.RegionSelection{MinK: k, MaxK: k}
			for _, raw := range requests {
				a, err := EmbedHTTPMultiInto(raw, cfg, &lazy)
				if err != nil || lazy.delaySpectrum == featureplan.Eager {
					t.Fatal("lazy path", err)
				}
				b, err := EmbedHTTPMultiInto(raw, cfg, &eager)
				if err != nil || eager.delaySpectrum || !reflect.DeepEqual(a, b) {
					t.Fatalf("feature=%d K=%d length=%d mismatch or err %v", feature, k, len(raw), err)
				}
				for i, x := range a.Vector {
					if math.Float32bits(x) != math.Float32bits(b.Vector[i]) {
						t.Fatalf("feature=%d K=%d pool bit mismatch %d", feature, k, i)
					}
				}
			}
		}
	}
}

func TestShortDecimalCompleteDomain(t *testing.T) {
	var global, wantGlobal HTTPGlobalVector
	for _, raw := range []string{"", "-", "-1", "+1", "1e3", "0.01", "12345", " 12", "1\x00", "1\xff"} {
		var v PVec2x
		if projectDecimal([]byte(raw), &v) || v != (PVec2x{}) {
			t.Fatalf("admitted %q", raw)
		}
	}
	var digits [4]byte
	for width, limit := 1, 10; width <= 4; width, limit = width+1, limit*10 {
		for value := range limit {
			q := value
			for i := width - 1; i >= 0; i-- {
				digits[i] = '0' + byte(q%10)
				q /= 10
			}
			raw := digits[:width]
			var got, want PVec2x
			if !projectDecimal(raw, &got) {
				t.Fatalf("rejected %q", raw)
			}
			projectScalar(raw, cleanNumber, &want)
			for i := range got {
				if math.Float32bits(got[i]) != math.Float32bits(want[i]) {
					t.Fatalf("changed %q feature %d", raw, i)
				}
			}
			global.observeDecimal(&got)
			wantGlobal.observe(&want, LocQuery, 0, 0, ragel.SyntaxWindow{})
			if global != wantGlobal {
				t.Fatalf("changed running sums for %q", raw)
			}
		}
	}
}
