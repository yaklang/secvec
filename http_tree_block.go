//go:build minirehs_regions

package secvec

// The deployed request, value and review forests are at most five
// decisions deep. For these short trees, trade a bounded amount of shared
// model memory for fixed-depth traversal with two independent dependency
// chains. Always sum in original order and test at the same eight-tree
// boundaries as the general representation.
type httpTreeBlock [8]httpLevelTree

type httpLevelTree struct {
	threshold [32]float32
	feature   [32]uint8
	leaf      [32]float64
}

// compileHTTPTreeBlocks accepts only validated forests. The extra table
// costs 416 bytes/tree (130 KiB total for the three embedded forests).
// A deeper tree or a nonstandard block count requests ordinary traversal.
func compileHTTPTreeBlocks(trees [][]httpParamNode) []httpTreeBlock {
	return compileHTTPBlocks(trees, 5)
}

// The ranker only needs three levels. Use the same representation with
// leaves beginning at 1<<depth and reject trees with deeper splits.
func compileHTTPBlocks(trees [][]httpParamNode, depth uint) []httpTreeBlock {
	if depth != 3 && depth != 5 {
		return nil
	}
	leaves := 1 << depth
	if len(trees) < 8 || len(trees) > 256 || len(trees)%8 != 0 {
		return nil
	}
	out := make([]httpTreeBlock, len(trees)/8)
	for i, nodes := range trees {
		if len(nodes) >= 2*leaves {
			return nil
		}
		t := &out[i/8][i%8]
		// Heap order. At early leaves both implicit branches reach
		// the same value, even if coordinate zero contains NaN.
		var at [64]uint8
		for j := 1; j < leaves; j++ {
			n := nodes[at[j]]
			if n.feature == httpParamLeaf {
				at[2*j], at[2*j+1] = at[j], at[j]
				continue
			}
			if n.feature > 255 {
				return nil
			}
			t.feature[j] = uint8(n.feature)
			t.threshold[j] = httpSplitFloor(n.value)
			at[2*j], at[2*j+1] = n.left, n.right
		}
		for j := 0; j < leaves; j++ {
			n := nodes[at[leaves+j]]
			if n.feature != httpParamLeaf {
				return nil
			}
			t.leaf[j] = n.value
		}
	}
	return out
}

// The five calls visit heap levels [1], [2,3], ..., [16,31].
// The result in [32,63] indexes the leaf array by its low five bits.
func (t *httpLevelTree) next(v []float32, i uint8) uint8 {
	k := i & 31
	child := i*2 + 1
	if v[t.feature[k]] <= t.threshold[k] {
		child = i * 2
	}
	return child
}

func (block *httpTreeBlock) add(sum float64, v []float32) float64 {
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
func (block *httpTreeBlock) addRank(sum float64, v []float32) float64 {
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
