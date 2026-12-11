package secvec

import (
	"math"
	"sort"
)

const sphereTile = 16

// Pack each class separately. The leaf order is shared across masks; spherical
// centers and radii are fitted separately in each mask's weighted coordinates.
func (m *Model) packSphereLeaves(ids []int32, fine []float32) {
	d := m.effectiveDim()
	groups := len(ids) / sphereTile
	tile := 0
	for c, entry := range m.Classes {
		base := m.classProtoOff[c]
		n := len(entry.Prototypes)
		order := make([]int, n)
		score := make([]float64, n)
		for i := range order {
			order[i] = i
		}
		full := m.protoInvNorm[(1<<(d/64))-1]
		for len(order) > 0 {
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

func (m *Model) fitSphereCaps(ids []int32, fine, coarse, cosRadius, sinRadius, fineNorm []float32, groups, stride int) {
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
				minCos := -2. // Invalid weighted norm: require exhaustive scoring of this leaf.
				if valid && length > 0 {
					normC := 1 / math.Sqrt(length)
					var dots [sphereTile]float64
					for k, w := range m.FeatureWeights[:d] {
						v := sum[k] * normC
						coarse[(slot*d+k)*stride+tile] = float32(v)
						for j := range inv {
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
				cosRadius[slot*groups+tile] = float32(minCos)
				sinRadius[slot*groups+tile] = float32(math.Sqrt(max(0., 1-minCos*minCos)))
				tile++
			}
		}
	}
}
