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

type rankNode struct {
	threshold uint32
	feature   uint16
	children  uint16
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
	if total < 16*len(m.trees) {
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
				tree.nodes[p].children = uint16(p) * 257
				continue
			}
			tree.nodes[p] = rankNode{
				threshold: rankKey(httpSplitFloor(n.value)), feature: n.feature,
				children: uint16(at[n.left]) | uint16(at[n.right])<<8,
			}
		}
	}
	f.fallback = nil
	f.blocks = blocks
	return f
}

func (t *rankTree) next(v *rankKeys, i uint8) uint8 {
	n := t.nodes[i&63]
	// Subtraction wraps only for the right child. The operands are
	// uint32, so the high bit of the difference is exactly the borrow.
	right := (uint64(n.threshold) - uint64(v[n.feature&1023])) >> 63
	return uint8(n.children >> (right << 3))
}

func (f *rankForest) score(v []float32, k *rankKeys) float64 {
	if f.fallback != nil {
		return f.fallback.margin(v)
	}
	sum := f.bias
	for i := range f.blocks {
		b := &f.blocks[i]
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
	}
	return sum
}
