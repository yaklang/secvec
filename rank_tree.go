package secvec

import "math"

// Compile only the optional ranking models. A block interleaves eight
// independent walks, allowing loads from the next tree while a split is
// evaluated. Leaves retain their float64 values and original summation order.
type rankForest struct {
	width                      int
	bias, weak, decision, high float64
	fallback                   *httpForest
	blocks                     []rankTreeBlock
}

type rankTreeBlock struct {
	tree  [8]rankTree
	depth int
}

type rankTree struct {
	// Branches occupy 0..30. Leaves in 32..63 point to themselves
	// until the last level, even for NaN coordinates.
	nodes  [64]rankNode
	values [32]float64
}

// Read the threshold, feature and both children with one aligned load.
// This is an in-memory layout only. No floating point bits are dropped.
type rankNode uint64

func rankBranch(threshold uint32, feature uint16, left, right uint8) rankNode {
	return rankNode(uint64(threshold)<<32 | uint64(feature)<<16 | uint64(right)<<8 | uint64(left))
}

type rankKeys [1024]uint32

// Map float32 to ordered unsigned keys, collapsing signed zero. Both
// signs of NaN compare above every finite threshold, taking the right
// branch just as in httpLeaf. Thresholds are validated before compilation.
func rankKey(x float32) uint32 {
	u := math.Float32bits(x)
	if u<<1 == 0 {
		return 1 << 31
	}
	if u<<1 > 0xff000000 {
		return math.MaxUint32
	}
	return u ^ (uint32(int32(u)>>31) | 1<<31)
}

func (k *rankKeys) encode(v []float32) {
	dst := k[:len(v)]
	for i, x := range v {
		dst[i] = rankKey(x)
	}
}

// Input is a validated forest. Child indices are forward-only and unique,
// so the depth and the two node number spaces can be built in one pass.
// Keep ordinary traversal for custom shapes, including sparse tiny trees.
func compileRankForest(m *httpForest) *rankForest {
	f := &rankForest{width: m.width, bias: m.bias, weak: m.weak, decision: m.decision, high: m.high, fallback: m}
	if len(m.trees)%8 != 0 || m.width > len(rankKeys{}) {
		return f
	}
	total := 0
	for _, nodes := range m.trees {
		if len(nodes) > 63 {
			return f
		}
		total += len(nodes)
	}
	// Include the shallow expression heads. Keep very small trees in
	// their compact form instead of padding them to a full block.
	if total < 12*len(m.trees) {
		return f
	}
	blocks := make([]rankTreeBlock, len(m.trees)/8)
	for i, nodes := range m.trees {
		b := &blocks[i/8]
		tree := &b.tree[i%8]
		var at, depth [64]uint8
		var split, leaf uint8
		for j, n := range nodes {
			if n.feature == httpParamLeaf {
				at[j] = 32 + leaf
				tree.values[leaf] = n.value
				leaf++
				continue
			}
			if depth[j] >= 8 {
				return f
			}
			depth[n.left], depth[n.right] = depth[j]+1, depth[j]+1
			b.depth = max(b.depth, int(depth[j])+1)
			at[j] = split
			split++
		}
		if len(nodes) == 1 {
			// A constant tree always returns leaf zero.
			continue
		}
		for j, n := range nodes {
			p := at[j]
			if n.feature == httpParamLeaf {
				tree.nodes[p] = rankBranch(0, 0, p, p)
				continue
			}
			tree.nodes[p] = rankBranch(rankKey(httpSplitFloor(n.value)), n.feature, at[n.left], at[n.right])
		}
	}
	f.fallback = nil
	f.blocks = blocks
	return f
}

func (t *rankTree) next(v *rankKeys, i uint8) uint8 {
	n := uint64(t.nodes[i&63])
	// Both keys are uint32. A borrow sets bit 63 exactly when the
	// right child wins. Move it to bit 3 to select byte zero or one.
	diff := (n >> 32) - uint64(v[(n>>16)&1023])
	return uint8(n >> ((diff >> 60) & 8))
}

func (f *rankForest) score(v []float32, k *rankKeys) float64 {
	if f.fallback != nil {
		return f.fallback.margin(v)
	}
	sum := f.bias
	for i := range f.blocks {
		sum = f.blocks[i].add(sum, k)
	}
	return sum
}

func (b *rankTreeBlock) add(sum float64, k *rankKeys) float64 {
	t := &b.tree
	var a0, a1, a2, a3, a4, a5, a6, a7 uint8
	for j := 0; j < b.depth; j++ {
		a0 = t[0].next(k, a0)
		a1 = t[1].next(k, a1)
		a2 = t[2].next(k, a2)
		a3 = t[3].next(k, a3)
		a4 = t[4].next(k, a4)
		a5 = t[5].next(k, a5)
		a6 = t[6].next(k, a6)
		a7 = t[7].next(k, a7)
	}
	sum += t[0].values[a0&31]
	sum += t[1].values[a1&31]
	sum += t[2].values[a2&31]
	sum += t[3].values[a3&31]
	sum += t[4].values[a4&31]
	sum += t[5].values[a5&31]
	sum += t[6].values[a6&31]
	sum += t[7].values[a7&31]
	return sum
}
