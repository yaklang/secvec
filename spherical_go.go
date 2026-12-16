package secvec

import (
	"math"

	"github.com/yaklang/secvec/internal/ordered"
)

// A tile stays entirely within one class, in original prototype order.
// Each active tier mask has a different normalization. Both the center
// and the radius refer to already normalized prototypes, so the query is
// exactly the same weighted float32 query as in addPrototypeColumns.
type goSpherePlan struct {
	class  []int
	offset []int
	tier   [8]goSphereTier
}

type goSphereTier struct {
	center         []float32
	radius, margin []float64
}

const maxGoSphereTiles = 2048

func (m *Model) planGoSpheres() *goSpherePlan {
	d := m.effectiveDim()
	if !m.fastReady || m.totalProtos <= 512 || m.totalProtos > maxGoSphereTiles*sphereTile || len(m.Classes) > 64 {
		return nil
	}
	g := &goSpherePlan{}
	for c := range m.Classes {
		g.class = append(g.class, len(g.offset))
		for j := m.classProtoOff[c]; j < m.classProtoOff[c+1]; j += sphereTile {
			g.offset = append(g.offset, j)
		}
	}
	tiles := len(g.offset)
	if tiles > maxGoSphereTiles {
		return nil
	}
	g.class = append(g.class, tiles)
	g.offset = append(g.offset, m.totalProtos)
	// For finite operands bounded by 2^16 and inverse norms at most
	// 10^6, neither a raw dot, a scaled score nor a center dot can
	// overflow float32, even with 256 active dimensions.
	for _, v := range m.protoColT {
		if !(v >= -65536 && v <= 65536) {
			return nil
		}
	}
	any := false
	for mask := 1; mask < 1<<(d/64); mask += 2 {
		norms := m.protoInvNorm[mask]
		for _, iv := range norms {
			if !(iv >= 0 && iv <= 1e6) {
				return nil
			}
		}
		t := &g.tier[mask/2]
		t.center = make([]float32, d*tiles)
		t.radius = make([]float64, tiles)
		t.margin = make([]float64, tiles)
		for i, start := range g.offset[:tiles] {
			end := g.offset[i+1]
			var distances [sphereTile]float64
			var centerNorm float64
			for k := 0; k < d; k++ {
				if mask&(1<<(k/64)) == 0 {
					continue
				}
				row := m.protoColT[k*m.totalProtos+start : k*m.totalProtos+end]
				var sum float64
				for j, v := range row {
					sum += float64(v) * float64(norms[start+j])
				}
				center := float32(sum / float64(len(row)))
				t.center[k*tiles+i] = center
				centerNorm += float64(center) * float64(center)
				for j, v := range row {
					delta := float64(v)*float64(norms[start+j]) - float64(center)
					distances[j] += delta * delta
				}
			}
			var maxSq float64
			for _, r := range distances {
				maxSq = max(maxSq, r)
			}
			t.radius[i] = math.Sqrt(maxSq)
			t.margin[i] = (math.Sqrt(centerNorm) + t.radius[i]) / 4096
		}
		if !g.useful(t, d) {
			*t = goSphereTier{}
		} else {
			any = true
		}
	}
	if !any {
		return nil
	}
	return g
}

// Estimate whether a class can benefit from routing at all. The sum of
// the distances of two centers to their class mean bounds the distance
// between them. If this is no larger than the radius then the tile's
// upper bound cannot be below the other center's lower bound. Rounding
// here can only change the choice of exhaustive vs. bounded execution.
func (g *goSpherePlan) useful(t *goSphereTier, d int) bool {
	tiles := len(t.radius)
	potential := 0
	var distance [maxGoSphereTiles]float64
	for c, first := range g.class[:len(g.class)-1] {
		end := g.class[c+1]
		if end-first < 2 {
			continue
		}
		for k := 0; k < d; k++ {
			v := t.center[k*tiles+first : k*tiles+end]
			var mean float64
			for _, x := range v {
				mean += float64(x)
			}
			mean /= float64(len(v))
			for j, x := range v {
				delta := float64(x) - mean
				distance[first+j] += delta * delta
			}
		}
		var maxDist float64
		for j := first; j < end; j++ {
			distance[j] = math.Sqrt(distance[j])
			maxDist = max(maxDist, distance[j])
		}
		for j := first; j < end; j++ {
			if distance[j]+maxDist > t.radius[j]+t.margin[j] {
				potential += g.offset[j+1] - g.offset[j]
			}
		}
	}
	return potential >= g.offset[tiles]/8
}

// Before the common positive invDA scaling, the greatest dot in a tile
// is at least the dot of its mean and no greater than that dot plus
// ||query|| * radius. The mean is rounded once to the stored center.
// For either Go multiply/add order, gamma(514) < 3.1e-5. Applied to
// sum(abs(q*z)) <= ||q|| * ||z|| for both the center and prototype
// dots, the combined error (including mean rounding) is below 1/4096
// times ||q|| * (||center|| + radius). The absolute allowance covers
// subnormal terms even after division by the smallest supported invDA.
// Equality must survive: the earliest prototype wins a tie.
func (m *Model) routedGoScores(q []float32, mask int, invDA float32, sims []float32, ids []int) bool {
	g := m.goSphere
	if g == nil || mask < 1 || mask >= 16 || mask&1 == 0 || !(invDA >= 1e-6 && invDA <= 1e6) {
		return false
	}
	t := &g.tier[mask/2]
	tiles := len(t.radius)
	if tiles == 0 || len(q)*tiles != len(t.center) || len(g.class) != len(sims)+1 {
		return false
	}
	var sq float64
	for k, v := range q {
		if v == 0 {
			continue
		}
		if !(v >= -65536 && v <= 65536) || mask&(1<<(k/64)) == 0 {
			return false
		}
		sq += float64(v) * float64(v)
	}
	norm := math.Sqrt(sq)
	var buf [maxGoSphereTiles]float32
	candidates := buf[:tiles]
	addPrototypeColumns(candidates, q, t.center, tiles, 0)
	var skip [maxGoSphereTiles]bool
	excluded := 0
	for c := range sims {
		first, end := g.class[c], g.class[c+1]
		if end-first < 2 {
			continue
		}
		lower := math.Inf(-1)
		for i := first; i < end; i++ {
			lower = max(lower, float64(candidates[i])-norm*t.margin[i]-1e-25)
		}
		for i := first; i < end; i++ {
			upper := float64(candidates[i]) + norm*(t.radius[i]+t.margin[i]) + 1e-25
			if upper < lower {
				skip[i] = true
				excluded += g.offset[i+1] - g.offset[i]
			}
		}
	}
	if excluded < m.totalProtos/8 {
		return false
	}
	var input ordered.Query
	if !input.Prepare(q, m.protoColT, m.totalProtos) {
		return false
	}
	norms := m.protoInvNorm[mask]
	dots := buf[:1024]
	c := 0
	for i := 0; i < tiles; {
		if skip[i] {
			i++
			continue
		}
		start := g.offset[i]
		for i < tiles && !skip[i] && g.offset[i+1]-start <= len(dots) {
			i++
		}
		end := g.offset[i]
		x := dots[:end-start]
		clear(x)
		input.Add(x, start)
		for p := start; p < end; {
			for m.classProtoOff[c+1] <= p {
				c++
			}
			limit := min(end, m.classProtoOff[c+1])
			for ; p < limit; p++ {
				sim := x[p-start] * invDA * norms[p]
				if sim > sims[c] {
					sims[c], ids[c] = sim, p-m.classProtoOff[c]
				}
			}
		}
	}
	return true
}
