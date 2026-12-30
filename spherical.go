package secvec

import (
	"math"

	"github.com/yaklang/secvec/internal/ordered"
)

const (
	sphereTile   = ordered.SphereTile
	sphereBands  = 16
	maxSuperCaps = 256
)

// Pack each class separately using a greedy nearest-neighbor chain so multi-modal
// classes visit each mode contiguously without mixing leftover points across modes,
// then split multi-tile classes at their widest inter-mode boundaries.
func (m *Model) packSphereLeaves(ids []int32, fine []float32, parents []sphereParent) {
	d := m.effectiveDim()
	groups := len(ids) / sphereTile
	full := m.protoInvNorm[(1<<(d/64))-1]
	tile, parent := 0, 0

	for c, entry := range m.Classes {
		base := m.classProtoOff[c]
		n := len(entry.Prototypes)
		if n == 0 {
			continue
		}
		L := (n + sphereTile - 1) / sphereTile
		tail := (n-1)%sphereTile + 1
		baseTile := tile

		protoCos := func(i, j int) float64 {
			a, b := entry.Prototypes[i].UnitCenter, entry.Prototypes[j].UnitCenter
			if len(a) < d || len(b) < d {
				return 0
			}
			var dot float64
			for k := 0; k < d; k++ {
				dot += float64(m.FeatureWeights[k]) * float64(a[k]) * float64(b[k])
			}
			return dot * float64(full[base+i]) * float64(full[base+j])
		}

		chain := make([]int, n)
		used := make([]bool, n)
		chain[0] = 0
		used[0] = true
		for step := 1; step < n; step++ {
			prev := chain[step-1]
			bestJ := -1
			bestSim := math.Inf(-1)
			for j := 0; j < n; j++ {
				if used[j] {
					continue
				}
				if s := protoCos(prev, j); s > bestSim {
					bestSim = s
					bestJ = j
				}
			}
			chain[step] = bestJ
			used[bestJ] = true
		}

		for t := 0; t < L; t++ {
			start := t * sphereTile
			count := min(sphereTile, n-start)
			dstTile := baseTile + t
			for lane, i := range chain[start : start+count] {
				ids[dstTile*sphereTile+lane] = int32(base + i)
				for k := 0; k < d; k++ {
					fine[(k*groups+dstTile)*sphereTile+lane] = m.protoColT[k*m.totalProtos+base+i]
				}
			}
		}
		tile += L

		pCount := 0
		for parent+pCount < len(parents) && parents[parent+pCount].class == c {
			pCount++
		}
		if pCount == 0 {
			continue
		}
		if pCount == 1 {
			parents[parent] = sphereParent{
				class:    c,
				first:    baseTile,
				end:      baseTile + L,
				classEnd: baseTile + L,
				tail:     tail,
			}
			parent++
			continue
		}

		boundarySim := make([]float64, L)
		for t := 1; t < L; t++ {
			lastPrev := chain[t*sphereTile-1]
			firstCur := chain[t*sphereTile]
			boundarySim[t] = protoCos(lastPrev, firstCur)
		}

		type seg struct{ a, b int }
		segs := make([]seg, 1, pCount)
		segs[0] = seg{0, L}
		for len(segs) < pCount {
			pickIdx := -1
			worstSpanSim := math.Inf(1)
			for si, sg := range segs {
				if sg.b-sg.a < 2 {
					continue
				}
				firstP := chain[sg.a*sphereTile]
				lastIdx := min(n-1, sg.b*sphereTile-1)
				spanSim := protoCos(firstP, chain[lastIdx])
				adjSpan := spanSim - 1e-4*float64(sg.b-sg.a)
				if adjSpan < worstSpanSim {
					worstSpanSim = adjSpan
					pickIdx = si
				}
			}
			if pickIdx < 0 {
				break
			}
			sg := segs[pickIdx]
			minB := math.Inf(1)
			for t := sg.a + 1; t < sg.b; t++ {
				if boundarySim[t] < minB {
					minB = boundarySim[t]
				}
			}
			mid := (sg.a + sg.b) / 2
			splitT := sg.a + 1
			bestMidDist := L + 1
			for t := sg.a + 1; t < sg.b; t++ {
				if boundarySim[t] <= minB+0.005 {
					dist := t - mid
					if dist < 0 {
						dist = -dist
					}
					if dist < bestMidDist {
						bestMidDist = dist
						splitT = t
					}
				}
			}
			segs = append(segs, seg{})
			copy(segs[pickIdx+2:], segs[pickIdx+1:len(segs)-1])
			segs[pickIdx] = seg{sg.a, splitT}
			segs[pickIdx+1] = seg{splitT, sg.b}
		}

		for s := 0; s < pCount; s++ {
			sg := segs[s]
			parents[parent] = sphereParent{
				class:    c,
				first:    baseTile + sg.a,
				end:      baseTile + sg.b,
				classEnd: baseTile + L,
				tail:     tail,
			}
			parent++
		}
	}
}

func (m *Model) fitSphereCaps(ids []int32, fine, coarse, cosRadius, sinRadius, fineNorm, deviation, bandRad []float32, groups, stride int) {
	d := m.effectiveDim()
	bw := d / sphereBands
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
					var bandSq [sphereBands][sphereTile]float64
					for k, w := range m.FeatureWeights[:d] {
						v := sum[k] * normC
						fv := float32(v)
						coarse[(slot*d+k)*stride+tile] = fv
						b := k / bw
						inMask := mask&(1<<(k/64)) != 0
						for j := range inv {
							pVal := float64(local[k*groups*sphereTile+j])
							if inMask {
								diff := pVal*float64(inv[j]) - float64(fv)
								width = max(width, math.Abs(diff))
								bandSq[b][j] += diff * diff
							}
							dots[j] += float64(w) * v * pVal
						}
					}
					minCos = 1.
					for j, ip := range inv {
						minCos = min(minCos, dots[j]*float64(ip))
					}
					minCos = max(-1., minCos-2e-6)
					for b := 0; b < sphereBands; b++ {
						maxR := 0.0
						for j := range inv {
							maxR = max(maxR, math.Sqrt(bandSq[b][j]))
						}
						bandRad[(slot*sphereBands+b)*stride+tile] = float32(maxR + 1e-6)
					}
				} else {
					for b := 0; b < sphereBands; b++ {
						bandRad[(slot*sphereBands+b)*stride+tile] = 1e30
					}
				}
				deviation[slot*groups+tile] = float32(width + 1e-6)
				cosRadius[slot*groups+tile] = float32(minCos)
				sinRadius[slot*groups+tile] = float32(math.Sqrt(max(0., 1-minCos*minCos)))
				tile++
			}
		}
	}
}

type sphereParent struct{ class, first, end, classEnd, tail int }

func (m *Model) sphereParents(groups int) []sphereParent {
	if groups < 192 || groups > 4096 {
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
	budget := min(maxSuperCaps, max(64, groups/2))
	for total < budget {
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
		tail := 0
		if len(m.Classes[c].Prototypes) > 0 {
			tail = (len(m.Classes[c].Prototypes)-1)%sphereTile + 1
		}
		for p := 0; p < n; p++ {
			parents = append(parents, sphereParent{c, base + leaves[c]*p/n, base + leaves[c]*(p+1)/n, base + leaves[c], tail})
		}
		base += leaves[c]
	}
	return parents
}

func (m *Model) fitSuperCaps(parents []sphereParent, ids []int32, centers, cosine, sine, mean, deviation, bandRad []float32, superStride int) {
	d := m.effectiveDim()
	bw := d / sphereBands
	for mask := 1; mask < 1<<(d/64); mask += 2 {
		slot := mask / 2
		ip := m.protoInvNorm[mask]
		for j := 0; j < superStride; j++ {
			idx := slot*superStride + j
			cosine[idx] = -2
			deviation[idx] = float32(math.Inf(1))
			for b := 0; b < sphereBands; b++ {
				bandRad[(slot*sphereBands+b)*superStride+j] = 1e30
			}
		}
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
			index := slot*superStride + i
			if !valid || length <= 0 {
				continue
			}
			length = math.Sqrt(length)
			mean[index] = float32(length / float64(n))
			for k := range center[:d] {
				center[k] /= length
				centers[(slot*d+k)*superStride+i] = float32(center[k])
			}
			r := 1.
			width := 0.
			var maxBandR [sphereBands]float64
			for _, j := range points {
				var dot float64
				var bSq [sphereBands]float64
				invJ := float64(ip[j])
				for k, w := range m.FeatureWeights[:d] {
					val := float64(m.protoColT[k*m.totalProtos+int(j)])
					if mask&(1<<(k/64)) != 0 {
						diff := val*invJ - float64(centers[(slot*d+k)*superStride+i])
						width = max(width, math.Abs(diff))
						bSq[k/bw] += diff * diff
					}
					dot += float64(w) * center[k] * val
				}
				r = min(r, dot*invJ)
				for b := 0; b < sphereBands; b++ {
					maxBandR[b] = max(maxBandR[b], math.Sqrt(bSq[b]))
				}
			}
			r = max(-1., r-2e-6)
			cosine[index] = float32(r)
			sine[index] = float32(math.Sqrt(max(0., 1-r*r)))
			deviation[index] = float32(width + 1e-6)
			for b := 0; b < sphereBands; b++ {
				bandRad[(slot*sphereBands+b)*superStride+i] = float32(maxBandR[b] + 1e-6)
			}
		}
	}
}
