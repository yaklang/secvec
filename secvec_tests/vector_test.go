package secvec_tests

import (
	"fmt"
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

// Check the readout independently of its producer. HTTPParamVector uses a
// different schema after coordinate 87 and must never be explained as PVec2x.
func checkExplanation(t *testing.T, v []float32) {
	t.Helper()
	spec := sv.AllDimSpecs()
	seen := [sv.Dim4x]bool{}
	last := float32(math.Inf(1))
	for _, e := range sv.ExplainSlice(v, 0) {
		if e.Index < 0 || e.Index >= len(v) || seen[e.Index] {
			t.Fatalf("duplicate or absent index %d", e.Index)
		}
		seen[e.Index] = true
		d := spec[e.Index]
		if e.Value != v[e.Index] || e.Value > last || e.Name != d.Name || e.CNName != d.CNName || e.Group != d.Group || e.Tier != d.Tier || e.Kind != d.Kind {
			t.Fatalf("explanation detached at %d", e.Index)
		}
		last = e.Value
	}
	for i, x := range v {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) || seen[i] != (spec[i].Kind == sv.InterpWhiteBox && x > .02) {
			t.Fatalf("coordinate %d %s = %v, explained=%t", i, spec[i].Name, x, seen[i])
		}
	}
}

// The observed structure and the legacy numeric API have independent
// expected values. A pass checks observable behavior, not parser ownership.
func TestFeatureStructureReadout(t *testing.T) {
	for _, tc := range []struct {
		value            string
		depth, imbalance int
		score            float32
	}{
		{"price", 0, 0, 0},
		{"price(item)", 1, 0, .14},
		{"price(sum(item))", 2, 0, .28},
		{"price(sum(tax(item)))", 3, 0, .42},
		{"price(sum(tax(unit(item))))", 4, 0, .56},
		{"price(sum(tax(unit(box(item)))))", 5, 0, .56},
		{"price(item", 1, 1, .42},
	} {
		t.Run(tc.value, func(t *testing.T) {
			x := observe(t, vecplan.AnyText(), tc.value, ragel.EvidenceOutput, true)
			if x.stats.MaxDepth != tc.depth || x.facts.Raw.Surface.Imbalance != tc.imbalance ||
				vecplan.Project(x.facts.Raw).Has(vecplan.Call) != (tc.depth > 0 && tc.imbalance == 0) {
				t.Fatalf("depth=%d imbalance=%d calls=%x", x.stats.MaxDepth, x.facts.Raw.Surface.Imbalance, x.facts.Raw.Islands)
			}
			v := sv.EmbedPayload2xString(tc.value)
			if v[sv.DimBracketNesting] != tc.score {
				t.Fatalf("nesting=%g want %g", v[sv.DimBracketNesting], tc.score)
			}
			checkExplanation(t, v[:])
		})
	}
}

// From TestScalarAndStreamingSketchBits, TestRawHistogramEntropyUsesCompleteSpan
// and TestMatryoshkaPrefixIdentityAndSQ8. Include a short lane after a full
// batch to catch retained syntax or scalar accumulators.
func TestFeatureBatchCoordinates(t *testing.T) {
	inputs := [][]byte{[]byte("2048"), []byte("abc"), []byte("1.25"), []byte("price(a)"),
		[]byte("blue berry"), []byte("a%20b"), []byte("hello, 世界"), []byte("note: two"),
		[]byte("name=label"), []byte("3*(2+5)"), []byte("2048")}
	a := sv.EmbedPayloadBatch(inputs, make([]sv.PVec, len(inputs)))
	b := sv.EmbedPayload2xBatch(inputs, make([]sv.PVec2x, len(inputs)))
	for i, raw := range inputs {
		p := sv.EmbedPayload(raw)
		q := sv.EmbedPayload2x(raw)
		r := sv.EmbedPayload4x(raw)
		if p != a[i] || q != b[i] || p != q.ToPVec() || q != r.To2x() || r.ToPVec() != p {
			t.Fatalf("batch or nested prefixes changed in lane %d", i)
		}
		for j := sv.Dim2xHasHTTPCtx; j < sv.Dim4xWideSketchStart; j++ {
			if r[j] != 0 {
				t.Fatalf("context leak in lane %d, dimension %d", i, j)
			}
		}
		var counts [256]int
		for _, c := range raw {
			counts[c]++
		}
		h := 0.0
		for _, n := range counts {
			if n != 0 {
				p := float64(n) / float64(len(raw))
				h -= p * math.Log2(p)
			}
		}
		if math.Abs(float64(p[sv.DimShannonEntropy])-h/8) > 1e-6 ||
			math.Abs(float64(p[sv.DimPayloadLenLog])-math.Log1p(float64(len(raw)))/math.Log(4097)) > 1e-6 {
			t.Errorf("lane %d length or entropy not computed over its complete byte interval", i)
		}
		checkExplanation(t, r[:])
	}
}

func TestFeatureHTTPFieldReadout(t *testing.T) {
	const text = "price(sum(item))"
	for _, tc := range []struct {
		name, raw string
		loc       sv.ParamLocation
		code      float32
	}{
		{"query", "GET /?note=" + text + " HTTP/1.1\r\nHost: example.test\r\n\r\n", sv.LocQuery, .4},
		{"form", post(formType, "note="+text), sv.LocBody, .6},
		{"cookie", "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: note=" + text + "\r\n\r\n", sv.LocCookie, 1},
		{"json", post("application/json", "{\"note\":\""+text+"\"}"), sv.LocBody, .6},
		{"text", post("text/plain", text), sv.LocBody, .6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd, vecs := sv.DissectHTTPParamsInto([]byte(tc.raw), nil, nil)
			if fd.Vec2x.ToPVec() != fd.AggPayloadVec || len(fd.Params) != len(vecs) {
				t.Fatal("dissection shape")
			}
			count := 0
			for i, f := range fd.Params {
				if f.Location != tc.loc || f.Value != text {
					continue
				}
				count++
				if f.Vec != f.Vec2x.ToPVec() || f.Vec[sv.DimBracketNesting] != .28 || f.Vec2x[sv.Dim2xParamLocCode] != tc.code || f.Vec2x[sv.Dim2xHasHTTPCtx] != 1 {
					t.Fatalf("depth=%g location=%g context=%g", f.Vec[sv.DimBracketNesting], f.Vec2x[sv.Dim2xParamLocCode], f.Vec2x[sv.Dim2xHasHTTPCtx])
				}
				for j := 0; j < sv.Dim2xHasHTTPCtx; j++ {
					if f.Vec2x[j] != vecs[i][j] {
						t.Fatalf("field prefix changed at %d", j)
					}
				}
				checkExplanation(t, f.Vec2x[:])
			}
			if count != 1 {
				t.Fatalf("complete nested field occurrences=%d want 1", count)
			}
		})
	}
}

// A response must neither acquire a request parameter nor inherit a prior
// status from a reused worker. Check the four status dimensions together.
func TestFeatureResponseReadout(t *testing.T) {
	req := []byte("GET /cart?size=7 HTTP/1.1\r\nHost: example.test\r\n\r\n")
	idx := [4]int{sv.Dim2xHTTPStatus2xx3xx, sv.Dim2xHTTPStatus401403, sv.Dim2xHTTPStatus404, sv.Dim2xHTTPStatus5xx}
	var ws sv.FlowWorkspace
	for _, tc := range []struct {
		code int
		want [4]float32
	}{
		{200, [4]float32{1, 0, 0, 0}}, {204, [4]float32{1, 0, 0, 0}}, {304, [4]float32{.5, 0, 0, 0}},
		{401, [4]float32{0, 1, 0, 0}}, {403, [4]float32{0, 1, 0, 0}}, {404, [4]float32{0, 0, 1, 0}},
		{422, [4]float32{0, 0, .8, 0}}, {500, [4]float32{0, 0, 0, 1}}, {0, [4]float32{}},
	} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			var response []byte
			if tc.code != 0 {
				response = []byte(fmt.Sprintf("HTTP/1.1 %d Result\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n", tc.code))
			}
			got, _ := sv.DissectHTTPParamsInto(req, response, &ws)
			if got.StatusCode != tc.code || got.Method != "GET" || got.Vec2x != sv.EmbedHTTP2x(req, response, sv.FlowMeta{}) || got.Vec2x.ToPVec() != got.AggPayloadVec {
				t.Fatalf("workspace changed transaction status=%d", got.StatusCode)
			}
			standalone := sv.EmbedResponse2x(response)
			for j, k := range idx {
				if got.Vec2x[k] != tc.want[j] || standalone[k] != tc.want[j] {
					t.Errorf("status %d d%d pair=%g response=%g want %g", tc.code, k, got.Vec2x[k], standalone[k], tc.want[j])
				}
			}
			checkExplanation(t, got.Vec2x[:])
		})
	}
}

// Preserve the compact readout for every coordinate, including the
// negative sketch lanes, not only the white-box subset.
func TestFeatureAllTierQuantization(t *testing.T) {
	var v sv.PVec4x
	values := []float32{-1.25, -1, -.875, -.5, -.125, 0, .125, .5, .875, 1, 1.25}
	for i := range v {
		v[i] = values[i%len(values)]
	}
	a, b, c := v.QuantizeSQ8(), v.To2x().QuantizeSQ8(), v.ToPVec().QuantizeSQ8()
	x, y, z := a.Dequantize(), b.Dequantize(), c.Dequantize()
	for i, n := range v {
		clamped := max(float32(-1), min(float32(1), n))
		want := int8(math.Round(float64(clamped) * 127))
		if a[i] != want || math.Abs(float64(x[i]-clamped)) > 0.5/127+1e-7 {
			t.Errorf("d%d packed=%d unpacked=%g", i, a[i], x[i])
		}
		if i < len(b) && (b[i] != a[i] || y[i] != x[i]) || i < len(c) && (c[i] != a[i] || z[i] != x[i]) {
			t.Errorf("dimension %d changed under narrower prefix", i)
		}
	}
}
