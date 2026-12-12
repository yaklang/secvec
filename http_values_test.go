//go:build minirehs_regions

package secvec

import (
	"bytes"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPValueCookieAndDelta(t *testing.T) {
	m, cfg := multiDefaults(t)
	cfg.Selection = ragel.RegionSelection{}
	var w HTTPRegionWorkspace
	defer w.Close()
	const value = "lang%3Den%26n%3D%22a%22%26p%3D%28ok%29"
	raw := []byte("GET /shop HTTP/1.1\r\nCookie: session=" + value + "; other=" + value + "; n=123; link=a%252Fb; text=alpha%00beta; __type=abc\r\n\r\n")
	before := bytes.Clone(raw)
	r, e := m.InspectValuesInto(raw, cfg, nil, &w)
	if e != nil || len(r.Values) != 6 || r.Regions.Refocused != 0 || r.Regions.Stats.PayloadBatches != 1 {
		t.Fatalf("values=%d stats=%+v err=%v", len(r.Values), r.Regions.Stats, e)
	}
	items := map[string]HTTPValueVector{}
	for i, f := range r.Regions.Fields {
		v := r.Values[i]
		if f.Location != LocCookie || v[DimValueCookie] != 1 || !slices.Equal(v[:88], f.Vector[:88]) {
			t.Fatal("carrier or payload changed")
		}
		items[f.Name] = v
	}
	v := items["session"]
	if v != items["other"] || v[DimValueMixed] != 0 || v[DimValueQuotes] != 0 || v[DimValuePercent] <= 0 || v[DimValueDecodedPairs] != 1 || v[DimValueNewQuotes] != 1 || v[DimValueNewSeparators] != 1 || v[DimValueNewBrackets] != 1 || v[DimValueCompression] <= 0 {
		t.Fatal("incorrect raw/decoded cookie comparison")
	}
	if items["n"][DimValueDigits] != 1 || items["n"][DimValueDecoded] != 0 || items["link"][DimValueNewPath] != 1 || items["link"][DimValueLayers] < .5 || items["text"][DimValueNUL] != 1 || items["__type"][DimValueMixed] != 1 || items["__type"][DimValueLetters] != 0 {
		t.Fatal("scalar, nested, NUL or mixed-key evidence")
	}
	if !bytes.Equal(raw, before) {
		t.Fatal("input changed")
	}
}

func TestHTTPValueSlotReplacement(t *testing.T) {
	m, cfg := multiDefaults(t)
	var all, top HTTPRegionWorkspace
	defer all.Close()
	defer top.Close()
	raw := []byte("GET /?n=1&n=9 HTTP/1.1\r\nCookie: " + strings.Repeat("v=ab%2Fcd; ", 17) + "v=onload=done; v=last%2Bvalue\r\n\r\n")
	full := cfg
	full.Selection = ragel.RegionSelection{}
	ref, e := m.InspectValuesInto(raw, full, nil, &all)
	if e != nil || len(ref.Values) != 21 || ref.Regions.Stats.PayloadBatches < 2 {
		t.Fatal(e, ref.Regions.Stats)
	}
	for _, k := range []int{1, 4, 12, 2, 1} {
		cfg.Selection = ragel.RegionSelection{MaxK: k}
		r, e := m.InspectValuesInto(raw, cfg, nil, &top)
		if e != nil || len(r.Values) != k || !slices.Equal(r.Values, ref.Values[:k]) || r.Regions.Refocused != 0 || r.Regions.Stats != ref.Regions.Stats {
			t.Fatal("rank/slot drift", k, e)
		}
		for i, field := range r.Regions.Fields {
			if field != ref.Regions.Fields[i] {
				t.Fatal("field drift", i)
			}
		}
	}
	raw = []byte("GET / HTTP/1.1\r\nCookie: long=" + strings.Repeat("abc%2F", 1500) + "\r\n\r\n")
	r, e := m.InspectValuesInto(raw, full, nil, &top)
	if e != nil || !r.Incomplete || len(r.Values) != 1 || r.Values[0][DimValueDecoded] != 0 || r.Regions.Refocused != 0 {
		t.Fatal("partial decoder stats used as complete", e)
	}
	if _, e = m.InspectValuesInto(nil, cfg, nil, &top); e == nil || top.values.active || top.context.active {
		t.Fatal("error leaked capture state")
	}
	if _, e = m.InspectValuesInto(raw, cfg, nil, nil); e == nil {
		t.Fatal("nil workspace")
	}
}

func TestHTTPValueModel(t *testing.T) {
	m, e := DefaultHTTPValueModel()
	if e != nil || m.width != len(HTTPValueVector{}) || DimValueCommonCategories+1 != len(HTTPValueVector{}) {
		t.Fatal("wrong schema", e)
	}
	var structure, delta bool
	for _, nodes := range m.trees {
		for _, node := range nodes {
			structure = structure || node.feature >= 96 && node.feature < 128
			delta = delta || node.feature >= 128 && node.feature < 160
		}
	}
	if !structure || !delta {
		t.Fatal("trained model has unused feature blocks")
	}
	bad := bytes.Clone(embeddedHTTPValue)
	bad[60] ^= 1
	for _, blob := range [][]byte{nil, bad, embeddedHTTPParam, embeddedHTTPRank, embeddedHTTPMulti} {
		if _, err := DecodeHTTPValueModel(blob); err == nil {
			t.Fatal("accepted mismatched schema or corrupt model")
		}
	}
	if _, e := DecodeHTTPMultiModel(embeddedHTTPValue); e == nil {
		t.Fatal("request schema accepted value forest")
	}
	if m.Predict(nil) != (HTTPParamPrediction{}) {
		t.Fatal("nil value accepted")
	}
}

func TestHTTPFilterTreeBounds(t *testing.T) {
	f, err := DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(70))
	var checked, skipped int
	for _, test := range [][2]*httpTreeCut{{&f.request, &f.highRequest}, {&f.weak, &f.weak}, {&f.decision, &f.decision}, {&f.high, &f.high}} {
		c, h := test[0], test[1]
		x := make([]float32, c.forest.width)
		for n := 0; n < 256; n++ {
			if n != 0 {
				for i := range x {
					x[i] = rng.Float32()*2 - 1
				}
			}
			margin := c.forest.margin(x)
			a, b, k := c.test(x, h)
			if a != (margin >= c.cut) || b != (margin >= h.cut) || k > len(c.forest.trees) {
				t.Fatalf("cut disagreement at %g", margin)
			}
			checked += k
			skipped += len(c.forest.trees) - k
			if n < 4 {
				for _, cut := range []float64{margin, math.Nextafter(margin, math.Inf(-1)), math.Nextafter(margin, math.Inf(1))} {
					exact := makeHTTPTreeCut(c.forest, cut)
					if hit, _, _ := exact.test(x, &exact); hit != (margin >= cut) {
						t.Fatal("adjacent threshold rounding")
					}
				}
			}
		}
	}
	if checked == 0 || skipped == 0 {
		t.Fatal("short circuit not exercised")
	}
	// Catastrophic cancellation at a block boundary must still follow
	// forward float64 addition and >= on ties.
	forest := httpForest{bias: 1e6}
	for _, leaf := range []float64{0, 0, 0, 0, 0, 0, 0, 0, 1e-12, -1e6} {
		forest.trees = append(forest.trees, []httpParamNode{{feature: httpParamLeaf, value: leaf}})
	}
	for _, v := range []float64{0, math.SmallestNonzeroFloat64, 1e-12} {
		c := makeHTTPTreeCut(&forest, v)
		if got, _, _ := c.test(nil, &c); got != (forest.margin(nil) >= v) {
			t.Fatal("unsafe cancellation")
		}
	}
}
