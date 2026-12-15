// Package httpwalk evaluates fixed-depth blocks of HTTP decision trees.
package httpwalk

import "math"

// Block stores eight shallow trees in heap order. Leaf additions always
// follow the original tree order. width covers every referenced feature,
// including ones on branches that the current input may never visit.
type Block struct {
	trees [8]tree
	width uint16
}

// SetSplit stores the first float above the inclusive cut so the native
// comparison can use carry directly. NaN input goes right in either form.
// Positive infinity has no successor and requires the general traversal.
func (b *Block) SetSplit(i, j int, feature uint8, cut float32) bool {
	if math.IsInf(float64(cut), 1) {
		return false
	}
	b.trees[i].feature[j], b.trees[i].threshold[j] = feature, math.Nextafter32(cut, float32(math.Inf(1)))
	b.width = max(b.width, uint16(feature)+1)
	return true
}

// SetLeaf assigns one leaf at the model's original precision.
func (b *Block) SetLeaf(i, j int, leaf float64) {
	b.trees[i].leaf[j] = leaf
}

type tree struct {
	threshold [32]float32
	feature   [32]uint8
	leaf      [32]float64
}

// The five calls visit heap levels [1], [2,3], ..., [16,31].
// The result in [32,63] indexes the leaf array by its low five bits.
func (t *tree) next(v []float32, i uint8) uint8 {
	k := i & 31
	child := i*2 + 1
	if v[t.feature[k]] < t.threshold[k] {
		child = i * 2
	}
	return child
}

func (b *Block) scalar5(sum float64, v []float32) float64 {
	block := &b.trees
	for i := 0; i < len(block); i += 2 {
		a, b := &block[i], &block[i+1]
		x, y := a.next(v, 1), b.next(v, 1)
		x, y = a.next(v, x), b.next(v, y)
		x, y = a.next(v, x), b.next(v, y)
		x, y = a.next(v, x), b.next(v, y)
		x, y = a.next(v, x), b.next(v, y)
		sum += a.leaf[x&31]
		sum += b.leaf[y&31]
	}
	return sum
}

// The region ranker has three decisions per tree. Four independent
// walks share a block and add their leaves in the original order.
func (b *Block) scalar3(sum float64, v []float32) float64 {
	block := &b.trees
	for i := 0; i < len(block); i += 4 {
		a, b, c, d := &block[i], &block[i+1], &block[i+2], &block[i+3]
		w, x, y, z := a.next(v, 1), b.next(v, 1), c.next(v, 1), d.next(v, 1)
		w, x, y, z = a.next(v, w), b.next(v, x), c.next(v, y), d.next(v, z)
		w, x, y, z = a.next(v, w), b.next(v, x), c.next(v, y), d.next(v, z)
		sum += a.leaf[w&7]
		sum += b.leaf[x&7]
		sum += c.leaf[y&7]
		sum += d.leaf[z&7]
	}
	return sum
}

// Add5 walks one decision block. Short vectors retain the checked scalar
// traversal, including its handling of unvisited branches.
func (b *Block) Add5(sum float64, v []float32) float64 {
	if native && len(v) > 0 && len(v) >= int(b.width) {
		return accumulate(b, &v[0], sum, b, 31)
	}
	return b.scalar5(sum, v)
}

func fits(blocks []Block, n int) bool {
	if n == 0 || len(blocks) == 0 {
		return false
	}
	for i := range blocks {
		if int(blocks[i].width) > n {
			return false
		}
	}
	return true
}

// Sum5 appends depth-five blocks to a running margin.
func Sum5(blocks []Block, sum float64, v []float32) float64 {
	if native && fits(blocks, len(v)) {
		return accumulate(&blocks[0], &v[0], sum, &blocks[len(blocks)-1], 31)
	}
	for i := range blocks {
		sum = blocks[i].scalar5(sum, v)
	}
	return sum
}

// Sum3 appends depth-three ranker blocks to a running margin.
func Sum3(blocks []Block, sum float64, v []float32) float64 {
	if native && fits(blocks, len(v)) {
		return accumulate(&blocks[0], &v[0], sum, &blocks[len(blocks)-1], 7)
	}
	for i := range blocks {
		sum = blocks[i].scalar3(sum, v)
	}
	return sum
}
