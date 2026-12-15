//go:build minirehs_regions

package secvec

import (
	_ "embed"
	"math"
	"sync"

	"github.com/yaklang/secvec/internal/httpwalk"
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
	fields []httpFeatureStep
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

// Addition of finite numbers is monotone, including rounded addition.
// Accumulate the minimum and maximum leaf of each tree in the very same
// order as inference. Prior to the first possible intersection with any
// return band, every input must continue. Do not assume independent splits
// are jointly achievable. An overestimate only starts lazy work earlier.
func (c *httpTreeCut) firstPossibleExit(high *httpTreeCut) int {
	lo, hi := c.forest.bias, c.forest.bias
	for i, tree := range c.forest.trees {
		if i%8 == 0 {
			l, h := c.bounds[i], high.bounds[i]
			if lo < l.lower || hi >= h.upper || l.upper < h.lower && hi >= l.upper && lo < h.lower {
				return i
			}
		}
		a, b := math.Inf(1), math.Inf(-1)
		for _, n := range tree {
			if n.feature == httpParamLeaf {
				a = min(a, n.value)
				b = max(b, n.value)
			}
		}
		lo += a
		hi += b
	}
	return len(c.forest.trees)
}

// test classifies at both thresholds without exposing a partial score.
// Pass the same cut twice when a single binary decision suffices.
func (c *httpTreeCut) test(v []float32, high *httpTreeCut) (hit, confident bool, trees int) {
	hit, confident, trees, _ = c.testPrefix(v, high)
	return
}

// testPrefix stops at the original decision boundary even when a caller
// also needs the score. Its last two outputs are a resumable prefix.
func (c *httpTreeCut) testPrefix(v []float32, high *httpTreeCut) (hit, confident bool, trees int, sum float64) {
	return c.testPooledPrefix(v, high, nil, nil)
}

type httpFeatureStep struct {
	before int
	dims   []uint8
	window bool
	review httpReviewGroups
}

type httpFeatureSource struct {
	report *HTTPMultiReport
	slot   *httpValueSlot
	region *HTTPRegion
}

func (s *httpFeatureStep) project(v []float32, from httpFeatureSource) {
	if from.report != nil {
		s.apply(from.report)
		return
	}
	if s.review != 0 {
		s.review.put(v, from.slot, from.region)
	}
	from.slot.counts.put(v, s.dims)
}

func (c *httpTreeCut) testPooledPrefix(v []float32, high *httpTreeCut, report *HTTPMultiReport, steps []httpFeatureStep) (hit, confident bool, trees int, sum float64) {
	return c.testProjectedPrefix(v, high, steps, httpFeatureSource{report: report})
}

func (c *httpTreeCut) testProjectedPrefix(v []float32, high *httpTreeCut, steps []httpFeatureStep, from httpFeatureSource) (hit, confident bool, trees int, sum float64) {
	return c.testBlocks(v, high, steps, from, 0)
}

// first is the earliest possible exit for this specific pair of cuts.
// Advance the guaranteed prefix in one call only on an already projected
// vector. With pending projections the step boundaries still apply.
func (c *httpTreeCut) testBlocks(v []float32, high *httpTreeCut, steps []httpFeatureStep, from httpFeatureSource, first int) (hit, confident bool, trees int, sum float64) {
	f := c.forest
	sum = f.bias
	start := 0
	if first > 0 && len(steps) == 0 && c.levels != nil && len(v) >= f.width {
		start = first
		sum = httpwalk.Sum5(c.levels[:start/8], sum, v)
	}
	for i := start; i < len(f.trees); i += 8 {
		if sum < c.bounds[i].lower {
			return false, false, i, sum
		}
		if sum >= high.bounds[i].upper {
			return true, true, i, sum
		}
		if sum >= c.bounds[i].upper && sum < high.bounds[i].lower {
			return true, false, i, sum
		}
		if len(steps) != 0 && steps[0].before == i {
			steps[0].project(v, from)
			steps = steps[1:]
		}
		if c.levels != nil && len(v) >= f.width {
			sum = c.levels[i/8].Add5(sum, v)
		} else {
			for _, nodes := range f.trees[i:min(i+8, len(f.trees))] {
				sum += httpLeaf(nodes, v)
			}
		}
	}
	return sum >= c.cut, sum >= high.cut, len(c.forest.trees), sum
}

// Add the remaining leaves directly to the prefix in forest order.
// Summing the suffix separately would round differently.
func (c *httpTreeCut) completeMargin(v []float32, trees int, sum float64) float64 {
	if c.levels != nil && len(v) >= c.forest.width {
		sum = httpwalk.Sum5(c.levels[trees/8:], sum, v)
	} else {
		for _, nodes := range c.forest.trees[trees:] {
			sum += httpLeaf(nodes, v)
		}
	}
	return sum
}
