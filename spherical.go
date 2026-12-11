package secvec

import (
	"math"
	"sort"
)

const sphereTile = 16

// Pack each class separately. The leaf order is shared across masks; spherical
// centers and radii are fitted separately in each mask's weighted coordinates.
func (m *Model) packSphereLeaves(ids []int32, fine []float32, parents []sphereParent) {
	d := m.effectiveDim()
	groups := len(ids) / sphereTile
	tile, parent := 0, 0
	for c, entry := range m.Classes {
		base := m.classProtoOff[c]
		n := len(entry.Prototypes)
		order := make([]int, n)
		score := make([]float64, n)
		for i := range order {
			order[i] = i
		}
		full := m.protoInvNorm[(1<<(d/64))-1]
		sortBySeed := func(order []int) {
			// The lowest unused index seeds a group; nearest neighbours constrain
			// the angular radius without assuming any order from the trainer.
			seed := order[0]
			for _, i := range order {
				seed = min(seed, i)
			}
			a := entry.Prototypes[seed].UnitCenter
			for _, i := range order {
				var dot float64
				p := entry.Prototypes[i].UnitCenter
				if len(a) >= d && len(p) >= d {
					for k := 0; k < d; k++ {
						dot += float64(m.FeatureWeights[k]) * float64(a[k]) * float64(p[k])
					}
				}
				score[i] = dot * float64(full[base+i]) * float64(full[base+seed])
			}
			sort.Slice(order, func(a, b int) bool {
				i, j := order[a], order[b]
				if score[i] == score[j] {
					return i < j
				}
				return score[i] > score[j]
			})
		}
		remaining := order
		for len(remaining) > 0 {
			limit := len(remaining)
			if len(parents) > 0 {
				limit = min(limit, (parents[parent].end-parents[parent].first)*sphereTile)
				if limit < len(remaining) {
					sortBySeed(remaining)
				}
				parent++
			}
			order, remaining = remaining[:limit], remaining[limit:]
			for len(order) > 0 {
				sortBySeed(order)
				count := min(sphereTile, len(order))
				for lane, i := range order[:count] {
					ids[tile*sphereTile+lane] = int32(base + i)
					for k := 0; k < d; k++ {
						fine[(k*groups+tile)*sphereTile+lane] = m.protoColT[k*m.totalProtos+base+i]
					}
				}
				order = order[count:]
				tile++
			}
		}
	}
}

func (m *Model) fitSphereCaps(ids []int32, fine, coarse, cosRadius, sinRadius, fineNorm, deviation []float32, groups, stride int) {
	d := m.effectiveDim()
	for mask := 1; mask < 1<<(d/64); mask += 2 {
		norm := m.protoInvNorm[mask]
		slot := mask / 2
		tile := 0
		for _, entry := range m.Classes {
			for start := 0; start < len(entry.Prototypes); start += sphereTile {
				count := min(sphereTile, len(entry.Prototypes)-start)
				var sum [DimPVec4x]float64
				var length float64
				valid := true
				local := fine[tile*sphereTile:]
				inv := fineNorm[(slot*groups+tile)*sphereTile:][:count]
				for j := range inv {
					inv[j] = norm[ids[tile*sphereTile+j]]
					valid = valid && inv[j] > 0
				}
				for k, w := range m.FeatureWeights[:d] {
					if mask&(1<<(k/64)) == 0 {
						continue
					}
					if w < 0 {
						valid = false
					}
					for j, ip := range inv {
						sum[k] += float64(local[k*groups*sphereTile+j]) * float64(ip)
					}
					length += float64(w) * sum[k] * sum[k]
				}
				width := math.Inf(1)
				minCos := -2. // Invalid weighted norm: require exhaustive scoring of this leaf.
				if valid && length > 0 {
					normC := 1 / math.Sqrt(length)
					width = 0
					var dots [sphereTile]float64
					for k, w := range m.FeatureWeights[:d] {
						v := sum[k] * normC
						coarse[(slot*d+k)*stride+tile] = float32(v)
						for j := range inv {
							if mask&(1<<(k/64)) != 0 {
								width = max(width, math.Abs(float64(local[k*groups*sphereTile+j])*float64(inv[j])-float64(float32(v))))
							}
							dots[j] += float64(w) * v * float64(local[k*groups*sphereTile+j])
						}
					}
					minCos = 1.
					for j, ip := range inv {
						minCos = min(minCos, dots[j]*float64(ip))
					}
					// Inflate the cap to account for FP32 prototype normalization.
					minCos = max(-1., minCos-2e-6)
				}
				deviation[slot*groups+tile] = float32(width + 1e-6)
				cosRadius[slot*groups+tile] = float32(minCos)
				sinRadius[slot*groups+tile] = float32(math.Sqrt(max(0., 1-minCos*minCos)))
				tile++
			}
		}
	}
}

// Each parent owns a contiguous run of class-pure leaves. Allocate the next
// parent to the class with the most leaves per parent, including short tails.
type sphereParent struct{ class, first, end, classEnd, tail int }

func (m *Model) sphereParents(groups int) []sphereParent {
	if groups < 128 || groups > 4096 {
		return nil
	}
	parts := make([]int, len(m.Classes))
	leaves := make([]int, len(parts))
	total := 0
	for i, c := range m.Classes {
		leaves[i] = (len(c.Prototypes) + sphereTile - 1) / sphereTile
		if leaves[i] > 0 {
			parts[i] = 1
			total++
		}
	}
	for total < 64 {
		pick := -1
		for c, n := range parts {
			if n > 0 && n < leaves[c] && (pick < 0 || leaves[c]*parts[pick] > leaves[pick]*n) {
				pick = c
			}
		}
		if pick < 0 {
			break
		}
		parts[pick]++
		total++
	}
	parents := make([]sphereParent, 0, total)
	base := 0
	for c, n := range parts {
		for p := 0; p < n; p++ {
			parents = append(parents, sphereParent{c, base + leaves[c]*p/n, base + leaves[c]*(p+1)/n, base + leaves[c], (len(m.Classes[c].Prototypes)-1)%sphereTile + 1})
		}
		base += leaves[c]
	}
	return parents
}

// Fit the enclosing radius against every original normalized point in the
// active metric. The center's pre-normalization length also supplies a lower
// bound on the best cosine via the mean dot product of its members.
func (m *Model) fitSuperCaps(parents []sphereParent, ids []int32, centers, cosine, sine, mean []float32) {
	d := m.effectiveDim()
	for mask := 1; mask < 1<<(d/64); mask += 2 {
		slot := mask / 2
		ip := m.protoInvNorm[mask]
		for i, p := range parents {
			n := (p.end - p.first) * sphereTile
			if p.end == p.classEnd {
				n -= sphereTile - p.tail
			}
			points := ids[p.first*sphereTile:][:n]
			var center [DimPVec4x]float64
			valid := true
			for _, j := range points {
				valid = valid && ip[j] > 0
				for k, w := range m.FeatureWeights[:d] {
					if mask&(1<<(k/64)) != 0 {
						valid = valid && w >= 0
						center[k] += float64(ip[j]) * float64(m.protoColT[k*m.totalProtos+int(j)])
					}
				}
			}
			var length float64
			for k, x := range center[:d] {
				length += float64(m.FeatureWeights[k]) * x * x
			}
			index := slot*64 + i
			cosine[index] = -2
			if !valid || length <= 0 {
				continue
			}
			length = math.Sqrt(length)
			mean[index] = float32(length / float64(n))
			for k := range center[:d] {
				center[k] /= length
				centers[(slot*d+k)*64+i] = float32(center[k])
			}
			r := 1.
			for _, j := range points {
				var dot float64
				for k, w := range m.FeatureWeights[:d] {
					dot += float64(w) * center[k] * float64(m.protoColT[k*m.totalProtos+int(j)])
				}
				r = min(r, dot*float64(ip[j]))
			}
			r = max(-1., r-2e-6)
			cosine[index] = float32(r)
			sine[index] = float32(math.Sqrt(max(0., 1-r*r)))
		}
	}
}
