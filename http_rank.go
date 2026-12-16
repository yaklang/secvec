//go:build minirehs_regions

package secvec

import (
	_ "embed"
	"math"
	"slices"
	"sync"

	"github.com/yaklang/secvec/internal/httpwalk"
)

// HTTPRegionRanker is a compact classifier trained on individually labelled
// payload prefixes. It needs neither the full parameter model nor any peers.
// Ranking priority is separate from the final request decision.
type HTTPRegionRanker struct {
	httpForest
	bands   []httpRankBand
	shallow []httpTreeBlock
}

//go:embed assets/http_rank.svhf
var embeddedHTTPRank []byte

var defaultHTTPRanker = sync.OnceValues(func() (*HTTPRegionRanker, error) {
	return DecodeHTTPRegionRanker(embeddedHTTPRank)
})

// DefaultHTTPRegionRanker returns the immutable, shared region ranker.
func DefaultHTTPRegionRanker() (*HTTPRegionRanker, error) { return defaultHTTPRanker() }

// DecodeHTTPRegionRanker accepts only 88-component SVHRNK01 trees.
func DecodeHTTPRegionRanker(data []byte) (*HTTPRegionRanker, error) {
	m, err := decodeHTTPForest(data, "SVHRNK01", 88, 88)
	if err != nil {
		return nil, err
	}
	return &HTTPRegionRanker{httpForest: *m, bands: compileRankBands(m), shallow: compileHTTPBlocks(m.trees, 3)}, nil
}

func (m *HTTPRegionRanker) rank(prefix []float32, evidence float32) float32 {
	if len(m.trees) == 0 {
		return evidence
	}
	return regionPriority(m.probability(prefix), evidence)
}

func regionPriority(p, evidence float32) float32 {
	// Compress the low end to avoid spending K on low-confidence fields.
	// Strong primitive evidence can independently exceed the expansion cut.
	return p*p + .125*evidence
}

// A band partitions one feature at every split used by the forest. For
// each interval, follow the path with all other coordinates zero. The
// intersection of its branch conditions guarantees exactly the same leaves,
// so no approximation, sample statistics or per-request cache is necessary.
type httpRankBand struct {
	through       float32
	probability   float32
	guards        []httpRankGuard
	needsSpectrum bool
}
type httpRankGuard struct {
	upper   float32
	feature uint8
}

func compileRankBands(m *httpForest) []httpRankBand {
	// Bound initialization for user-supplied models. Complex forests
	// without a compact path use ordinary traversal.
	const maxBands = 16
	through := []float32{float32(math.Inf(1))}
	for _, tree := range m.trees {
		for _, n := range tree {
			if n.feature != DimSymbolDensity {
				continue
			}
			x := httpSplitFloor(n.value)
			if !slices.Contains(through, x) {
				if len(through) == maxBands {
					return nil
				}
				through = append(through, x)
			}
		}
	}
	slices.Sort(through)
	bands := make([]httpRankBand, len(through))
	for i, upper := range through {
		b := &bands[i]
		b.through = upper
		var at [88]uint8
		sum := m.bias
		for _, tree := range m.trees {
			n := tree[0]
			for n.feature != httpParamLeaf {
				if n.feature == DimSymbolDensity {
					if float64(upper) <= n.value {
						n = tree[n.left]
					} else {
						n = tree[n.right]
					}
					continue
				}
				// The common nonnegative path needs only upper bounds.
				if n.value < 0 {
					return nil
				}
				if n.feature >= TransitionDimStart && n.feature < SketchDimStart+SketchDimCount {
					b.needsSpectrum = true
				}
				bound := httpSplitFloor(n.value)
				if index := at[n.feature]; index == 0 {
					// The region ranker schema has exactly 88 features.
					b.guards = append(b.guards, httpRankGuard{bound, uint8(n.feature)})
					at[n.feature] = uint8(len(b.guards))
				} else {
					g := &b.guards[index-1]
					g.upper = min(g.upper, bound)
				}
				n = tree[n.left]
			}
			sum += n.value
		}
		b.probability = float32(sigmoid64(sum))
	}
	return bands
}

func (m *HTTPRegionRanker) probability(prefix []float32) float32 {
	if p, ok := m.tryBandRank(prefix, false); ok {
		return p
	}
	return m.fullProbability(prefix)
}

// A match certifies a path through every tree. A missing coordinate
// may not participate in any comparison, even when its current value
// would take the common branch.
func (m *HTTPRegionRanker) tryBandRank(prefix []float32, pending bool) (float32, bool) {
	for i := range m.bands {
		b := &m.bands[i]
		if prefix[DimSymbolDensity] <= b.through {
			if pending && b.needsSpectrum {
				return 0, false
			}
			for _, g := range b.guards {
				if !(prefix[g.feature] <= g.upper) {
					return 0, false
				}
			}
			return b.probability, true
		}
	}
	return 0, false
}

// A band miss can depend on any of the 88 coordinates. Use complete
// prefixes and walk all trees, falling back for deeper custom forests.
func (m *HTTPRegionRanker) fullProbability(prefix []float32) float32 {
	if m.shallow == nil {
		return float32(sigmoid64(m.margin(prefix)))
	}
	sum := m.bias
	sum = httpwalk.Sum3(m.shallow, sum, prefix)
	return float32(sigmoid64(sum))
}
