//go:build minirehs_regions

package secvec

import (
	_ "embed"
	"math"
	"sync"
)

// HTTPValueModel scores a single value independently of the request model,
// its field name, route and peers. Instances can be shared across workers.
type HTTPValueModel httpForest

//go:embed assets/http_value.svhf
var embeddedHTTPValue []byte

var defaultHTTPValue = sync.OnceValues(func() (*HTTPValueModel, error) {
	return DecodeHTTPValueModel(embeddedHTTPValue)
})

// DefaultHTTPValueModel loads the optional field verifier.
func DefaultHTTPValueModel() (*HTTPValueModel, error) { return defaultHTTPValue() }

// DecodeHTTPValueModel accepts only the fixed-width SVHVAL01 schema.
func DecodeHTTPValueModel(data []byte) (*HTTPValueModel, error) {
	const width = len(HTTPValueVector{})
	m, err := decodeHTTPForest(data, "SVHVAL01", width, width)
	return (*HTTPValueModel)(m), err
}

// Predict evaluates the full field forest for diagnostics or offline scoring.
func (m *HTTPValueModel) Predict(v *HTTPValueVector) HTTPParamPrediction {
	if m == nil || len(m.trees) == 0 || v == nil {
		return HTTPParamPrediction{}
	}
	x := (*httpForest)(m).margin(v[:])
	return HTTPParamPrediction{
		Score: sigmoid64(x), SupportsHit: x >= m.weak,
		IsAttack: x >= m.decision, HighConfidence: x >= m.high,
	}
}

// A threshold test can often stop before computing the exact margin. At
// each tree boundary we precompute an interval outside which even the most
// favorable (or unfavorable) remaining leaves cannot change the answer.
type httpTreeCut struct {
	forest *httpForest
	cut    float64
	bounds []struct{ lower, upper float64 }
	levels []httpTreeBlock
}

func makeHTTPTreeCut(f *httpForest, cut float64) httpTreeCut {
	c := httpTreeCut{forest: f, cut: cut, bounds: make([]struct{ lower, upper float64 }, len(f.trees))}
	lo, hi := cut, cut
	for i := len(f.trees) - 1; i >= 0; i-- {
		minLeaf, maxLeaf := math.Inf(1), math.Inf(-1)
		for _, n := range f.trees[i] {
			if n.feature == httpParamLeaf {
				minLeaf, maxLeaf = min(minLeaf, n.value), max(maxLeaf, n.value)
			}
		}
		// Widen both before and after subtraction to cover rounding of the
		// original forward addition as well as this inverse operation.
		lo = math.Nextafter(math.Nextafter(lo, math.Inf(-1))-maxLeaf, math.Inf(-1))
		hi = math.Nextafter(math.Nextafter(hi, math.Inf(1))-minLeaf, math.Inf(1))
		c.bounds[i].lower, c.bounds[i].upper = lo, hi
	}
	return c
}

// test classifies at both thresholds without exposing a partial score.
// Pass the same cut twice when a single binary decision suffices.
func (c *httpTreeCut) test(v []float32, high *httpTreeCut) (hit, confident bool, trees int) {
	sum := c.forest.bias
	f := c.forest
	for i := 0; i < len(f.trees); i += 8 {
		if sum < c.bounds[i].lower {
			return false, false, i
		}
		if sum >= high.bounds[i].upper {
			return true, true, i
		}
		if sum >= c.bounds[i].upper && sum < high.bounds[i].lower {
			return true, false, i
		}
		if c.levels != nil && len(v) >= f.width {
			sum = c.levels[i/8].add(sum, v)
		} else {
			for _, nodes := range f.trees[i:min(i+8, len(f.trees))] {
				sum += httpLeaf(nodes, v)
			}
		}
	}
	return sum >= c.cut, sum >= high.cut, len(c.forest.trees)
}
