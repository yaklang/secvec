//go:build minirehs_regions

package secvec

import "github.com/yaklang/secvec/internal/httpwalk"

type httpTreeBlock = httpwalk.Block

// compileHTTPTreeBlocks accepts only validated forests. The extra table
// uses one 416-byte record per tree and a width check per eight.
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
		t := &out[i/8]
		// Heap order. At early leaves both implicit branches reach
		// the same value, even if coordinate zero contains NaN.
		var at [64]uint8
		for j := 1; j < leaves; j++ {
			n := nodes[at[j]]
			if n.feature == httpParamLeaf {
				at[2*j], at[2*j+1] = at[j], at[j]
				continue
			}
			if n.feature > 255 || !t.SetSplit(i%8, j, uint8(n.feature), httpSplitFloor(n.value)) {
				return nil
			}
			at[2*j], at[2*j+1] = n.left, n.right
		}
		for j := 0; j < leaves; j++ {
			n := nodes[at[leaves+j]]
			if n.feature != httpParamLeaf {
				return nil
			}
			t.SetLeaf(i%8, j, n.value)
		}
	}
	return out
}
