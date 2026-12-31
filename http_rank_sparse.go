//go:build minirehs_regions

package secvec

// A split reached with a proven numeric zero has one statically known
// successor. Store its address when loading the forest, independently of
// the sparse input. Only the parameter ranker owns this specialization.
func (m *HTTPRegionRanker) compileSparseZero() {
	m.sparseZero = make([][]uint8, len(m.trees))
	for i, nodes := range m.trees {
		take := make([]uint8, len(nodes))
		for j, n := range nodes {
			take[j] = n.right
			if 0 <= n.value {
				take[j] = n.left
			}
		}
		m.sparseZero[i] = take
	}
}

// sparsePriority requires all 88 owned coordinates. It cannot certify
// presence from the magnitude of a partial vector. Zeros select the same
// child as both signed float32 zeros would in httpLeaf. A NaN remains
// explicit. Tree order, leaf arithmetic and priority are unchanged.
func (m *HTTPRegionRanker) sparsePriority(v []float32, priority float32) float32 {
	var active [2]uint64
	for i, x := range v[:88] {
		if x != 0 {
			active[i>>6] |= 1 << (i & 63)
		}
	}
	total := m.bias
	for i, nodes := range m.trees {
		var at uint8
		for {
			n := nodes[at]
			if n.feature == httpParamLeaf {
				total += n.value
				break
			}
			if active[n.feature>>6]&(1<<(n.feature&63)) == 0 {
				at = m.sparseZero[i][at]
				continue
			}
			at = n.right
			if float64(v[n.feature]) <= n.value {
				at = n.left
			}
		}
	}
	return regionPriority(float32(sigmoid64(total)), priority)
}
