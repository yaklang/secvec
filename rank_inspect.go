package secvec

import (
	"errors"
	"math"
)

// RankNode describes a split or a leaf in a detached ranker layout.
// Children are indices into the same tree. Leaves carry a score in Value.
type RankNode struct {
	Feature     uint16
	Left, Right uint8
	Value       float64
}

// RankLeaf marks a terminal node, regardless of the serialized index width.
const RankLeaf = httpParamLeaf

// RankSplit gives the inclusive float32 cut used by compiled rankers.
func RankSplit(x float64) float32 { return httpSplitFloor(x) }

// RankOrder gives the exact comparison key, including signed zero and NaNs.
func RankOrder(x float32) uint32 { return rankKey(x) }

func rankTreeSnapshot(f *httpForest) [][]RankNode {
	trees := make([][]RankNode, len(f.trees))
	for i, tree := range f.trees {
		dst := make([]RankNode, len(tree))
		for j, n := range tree {
			dst[j] = RankNode{n.feature, n.left, n.right, n.value}
		}
		trees[i] = dst
	}
	return trees
}

// RankForestSpec describes the inputs of an offline numerical audit. It
// cannot be attached to a detector. Runtime model loaders enforce their own
// serialized schema, magnitude limits and integrity checks.
type RankForestSpec struct {
	Width int
	Bias  float64
	Trees [][]RankNode
}

// RankKeyWidth is the largest prefix supported by the ordered key layout.
const RankKeyWidth = len(rankKeys{})

// RankForestPlan owns a validated snapshot. It can compare a projection
// to ordinary tree traversal without exposing mutable inference state.
type RankForestPlan struct {
	source   *httpForest
	packed   *rankForest
	constant bool
}

func finiteRank(x float64) bool { return !math.IsInf(x, 0) && !math.IsNaN(x) }

// Compile validates a forward-only forest. A finite large bias is allowed
// so an audit can cover cancellation and order-sensitive accumulation.
func (s RankForestSpec) Compile() (*RankForestPlan, error) {
	invalid := errors.New("secvec: invalid rank forest specification")
	if s.Width < 1 || s.Width > RankKeyWidth || len(s.Trees) == 0 || len(s.Trees) > 1024 || !finiteRank(s.Bias) {
		return nil, invalid
	}
	f := &httpForest{width: s.Width, bias: s.Bias, trees: make([][]httpParamNode, len(s.Trees))}
	constant := true
	for i, src := range s.Trees {
		if len(src) == 0 || len(src) > 255 {
			return nil, invalid
		}
		var used [256]bool
		used[0] = true
		dst := make([]httpParamNode, len(src))
		for j, n := range src {
			if !used[j] || !finiteRank(n.Value) {
				return nil, invalid
			}
			if n.Feature == RankLeaf {
				if n.Left != 0 || n.Right != 0 {
					return nil, invalid
				}
			} else {
				constant = false
				if int(n.Feature) >= s.Width {
					return nil, invalid
				}
				for _, k := range [...]uint8{n.Left, n.Right} {
					if int(k) <= j || int(k) >= len(src) || used[k] {
						return nil, invalid
					}
					used[k] = true
				}
			}
			dst[j] = httpParamNode{value: n.Value, feature: n.Feature, left: n.Left, right: n.Right}
		}
		f.trees[i] = dst
	}
	return &RankForestPlan{source: f, packed: compileRankForest(f), constant: constant}, nil
}

// RankTrace contains the paths selected by a packed rank forest and a
// separate reference margin. Leaves are absent for scalar traversal.
type RankTrace struct {
	Score, Margin      float64
	Blocks             int
	Scalar, UsesSource bool
	Leaves             []float64
}

// Trace evaluates a full prefix using the same keys and blocks as the
// ranking heads. The returned leaves belong to the caller.
func (p *RankForestPlan) Trace(v []float32) (RankTrace, bool) {
	if p == nil || p.source == nil || len(v) < p.source.width {
		return RankTrace{}, false
	}
	v = v[:p.source.width]
	var k rankKeys
	k.encode(v)
	f := p.packed
	out := RankTrace{Score: f.score(v, &k), Margin: p.source.margin(v), Blocks: len(f.blocks), Scalar: f.fallback != nil, UsesSource: f.fallback == p.source}
	if len(f.blocks) != 0 {
		out.Leaves = make([]float64, len(f.blocks)*8)
		for j := range f.blocks {
			b := &f.blocks[j]
			for i := range b.tree {
				a := &b.tree[i]
				var pos uint8
				for n := 0; n < b.depth; n++ {
					pos = a.next(&k, pos)
				}
				out.Leaves[j*8+i] = a.values[pos&31]
			}
		}
	}
	return out, true
}
