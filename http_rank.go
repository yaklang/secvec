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
	bands              []httpRankBand
	zeroBands          []httpRankBand
	scalarBands        []httpRankBand
	deferred           []httpRankGuard
	shallow            []httpTreeBlock
	zeroSignalFast     bool
	safeBandMask       uint16
	emptyScore         float32
	maxDecimalScore    float32
	maxBand0Score      float32
	band0Through       float32
	maxNoSpectrumScore float32
	noSpectrumThrough  float32
	decimalScores      [maxPendingDecimal + 1]float32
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
	bands := compileRankBands(m)
	out := &HTTPRegionRanker{
		httpForest:  *m,
		bands:       bands,
		zeroBands:   filterRankBands(bands, zeroActionNonZeroDim),
		scalarBands: filterRankBands(bands, scalarNonZeroDim),
		deferred:    compileRankDeferral(m),
		shallow:     compileHTTPBlocks(m.trees, 3),
	}
	out.compileZeroSignalFastTables()
	return out, nil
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
// each interval, start with all other coordinates zero. The
// intersection of its branch conditions guarantees exactly the same leaves,
// so no approximation, sample statistics or per-request cache is necessary.
// A small grid can then extend this proof to additional coordinates.
type httpRankBand struct {
	through       float32
	probability   float32
	guards        []httpRankGuard
	needsSpectrum bool
	grid          *httpRankCube
}
type httpRankGuard struct {
	upper   float32
	feature uint8
}

func guardRankLeft(guards []httpRankGuard, at *[88]uint8, n httpParamNode) []httpRankGuard {
	bound := httpSplitFloor(n.value)
	if k := at[n.feature]; k != 0 {
		guards[k-1].upper = min(guards[k-1].upper, bound)
		return guards
	}
	// One-based indices in the 88-coordinate region ranker schema.
	at[n.feature] = uint8(len(guards) + 1)
	return append(guards, httpRankGuard{bound, uint8(n.feature)})
}

func usesSpectrum(n httpParamNode) bool {
	return n.feature >= TransitionDimStart && n.feature < SketchDimStart+SketchDimCount
}

// Compile sufficient conditions for no visited split to read the
// transition or sketch coordinates. Children follow their parent in
// a validated forest. Mark dependent subtrees bottom up, then guard
// only right subtrees hanging off the left spine. A dependency on the
// spine itself defeats this proof and keeps the ordinary eager path.
func compileRankDeferral(m *httpForest) []httpRankGuard {
	guards := make([]httpRankGuard, 0, 2)
	var at [88]uint8
	for _, tree := range m.trees {
		var dependent [256]bool
		for i := len(tree) - 1; i >= 0; i-- {
			n := tree[i]
			if n.feature != httpParamLeaf {
				dependent[i] = usesSpectrum(n) || dependent[n.left] || dependent[n.right]
			}
		}
		for j := uint8(0); dependent[j]; {
			n := tree[j]
			if usesSpectrum(n) {
				return nil
			}
			if dependent[n.right] {
				guards = guardRankLeft(guards, &at, n)
			}
			j = n.left
		}
	}
	return guards
}

func (m *HTTPRegionRanker) canDeferSpectrum(v []float32) bool {
	for _, g := range m.deferred {
		if !(v[g.feature] <= g.upper) {
			return false
		}
	}
	return m.deferred != nil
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
				if usesSpectrum(n) {
					b.needsSpectrum = true
				}
				b.guards = guardRankLeft(b.guards, &at, n)
				n = tree[n.left]
			}
			sum += n.value
		}
		b.probability = float32(sigmoid64(sum))
		// Bound the extra grid compilation work on user-supplied forests.
		if len(m.trees) <= 64 {
			b.expand(m)
		}
	}
	return bands
}

func (m *HTTPRegionRanker) probability(prefix []float32) float32 {
	if p, ok := m.tryBandRank(prefix, false); ok {
		return p
	}
	return m.fullProbability(prefix)
}

func zeroActionNonZeroDim(f uint8) bool {
	if f <= DimHeadTailDiverge {
		return f != DimURLEncodeDensity && f != DimNestedEncodeDepth && f != DimCommentNullSignal
	}
	if f >= TransitionDimStart && f < SketchDimStart+SketchDimCount {
		return true
	}
	return f == Dim2xSuppressProse || f == Dim2xSuppressSafeURI || f == Dim2xSuppressCleanStruct
}

func scalarNonZeroDim(f uint8) bool {
	if f <= DimTokenSwitchRate {
		return f != DimStructuredLike && f != DimURIPathLike && f != DimBinaryCtrlRatio
	}
	if f >= TransitionDimStart && f < SketchDimStart+SketchDimCount {
		return true
	}
	return f == DimHeadTailDiverge || f == Dim2xSuppressCleanStruct
}

func filterRankBands(bands []httpRankBand, active func(uint8) bool) []httpRankBand {
	if len(bands) == 0 {
		return nil
	}
	out := make([]httpRankBand, len(bands))
	for i, b := range bands {
		var keep []httpRankGuard
		for _, g := range b.guards {
			if active(g.feature) || g.upper < 0 {
				keep = append(keep, g)
			}
		}
		b.guards = keep
		out[i] = b
	}
	return out
}

func (m *HTTPRegionRanker) tryBandRankFiltered(prefix []float32, pending bool, bands []httpRankBand) (float32, bool) {
	dens := prefix[DimSymbolDensity]
	for i := range bands {
		b := &bands[i]
		if dens <= b.through {
			if pending && b.needsSpectrum {
				return 0, false
			}
			for _, g := range b.guards {
				if !(prefix[g.feature] <= g.upper) {
					return 0, false
				}
			}
			if g := b.grid; g != nil {
				a := rankCell(prefix[DimNumericPurity], g.cuts[0])
				j := rankCell(prefix[DimPayloadLenLog], g.cuts[1])
				k := rankCell(prefix[DimCaseFlipRate], g.cuts[2])
				return g.prob[a*9+j*3+k], true
			}
			return b.probability, true
		}
	}
	return 0, false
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
			if g := b.grid; g != nil {
				a := rankCell(prefix[DimNumericPurity], g.cuts[0])
				j := rankCell(prefix[DimPayloadLenLog], g.cuts[1])
				k := rankCell(prefix[DimCaseFlipRate], g.cuts[2])
				return g.prob[a*9+j*3+k], true
			}
			return b.probability, true
		}
	}
	return 0, false
}

// Walk every tree in the original order. Only coordinates proven
// unreachable by canDeferSpectrum may still be pending.
func (m *HTTPRegionRanker) fullProbability(prefix []float32) float32 {
	if m.shallow == nil {
		return float32(sigmoid64(m.margin(prefix)))
	}
	sum := m.bias
	sum = httpwalk.Sum3(m.shallow, sum, prefix)
	return float32(sigmoid64(sum))
}

// At most three intervals per coordinate. In each density band, collect
// the joint upper bounds on every path reachable by varying only the
// three coordinates below. Fall back to the original band when the
// intersection needs a lower bound, or the grid would be too large.
type httpRankCube struct {
	cuts [3][3]float32
	prob [27]float32
}

// The tree visits the right child if <= fails, including on NaN.
// The final representative is +Inf, beyond every finite split.
func rankCell(v float32, cuts [3]float32) int {
	if v <= cuts[0] {
		return 0
	}
	if v <= cuts[1] {
		return 1
	}
	return 2
}

func (b *httpRankBand) expand(m *httpForest) {
	var g httpRankCube
	inf := float32(math.Inf(1))
	for i := range g.cuts {
		g.cuts[i] = [3]float32{inf, inf, inf}
	}
	var guards []httpRankGuard
	var at [88]uint8
	var used, needsSpectrum bool
	for _, tree := range m.trees {
		// Validated children always follow their parent.
		var reachable [256]bool
		reachable[0] = true
		for i, n := range tree {
			if !reachable[i] || n.feature == httpParamLeaf {
				continue
			}
			if n.feature == DimSymbolDensity {
				if float64(b.through) <= n.value {
					reachable[n.left] = true
				} else {
					reachable[n.right] = true
				}
				continue
			}
			if n.value < 0 {
				return
			}
			var axis int
			switch n.feature {
			case DimNumericPurity:
				axis = 0
			case DimPayloadLenLog:
				axis = 1
			case DimCaseFlipRate:
				axis = 2
			default:
				needsSpectrum = needsSpectrum || usesSpectrum(n)
				guards = guardRankLeft(guards, &at, n)
				reachable[n.left] = true
				continue
			}
			used = true
			c := &g.cuts[axis]
			t := httpSplitFloor(n.value)
			if t != c[0] && t != c[1] {
				if c[1] != inf {
					return
				}
				c[0], c[1] = min(c[0], t), max(c[0], t)
			}
			reachable[n.left], reachable[n.right] = true, true
		}
	}
	if !used {
		return
	}
	// Use one representative per cell. Replaying the actual forest here
	// preserves the order and precision of every leaf contribution.
	var v [88]float32
	v[DimSymbolDensity] = b.through
	for i := range g.prob {
		v[DimNumericPurity] = g.cuts[0][i/9]
		v[DimPayloadLenLog] = g.cuts[1][i/3%3]
		v[DimCaseFlipRate] = g.cuts[2][i%3]
		g.prob[i] = float32(sigmoid64(m.margin(v[:])))
	}
	b.guards, b.needsSpectrum, b.grid = guards, needsSpectrum, &g
}
