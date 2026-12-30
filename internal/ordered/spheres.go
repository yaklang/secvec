package ordered

import "math"

// SphereTile is the shared grouping width in the portable and packed heads.
const SphereTile = 16

// SphereSpace is a borrowed, column-major prototype table. Offsets include
// the final sentinel. The model owns all slices and must rebuild the plan
// if it changes their contents.
type SphereSpace struct {
	Width, Count int
	Offsets      []int
	Columns      []float32
	Inverse      [16][]float32
}

// A tile stays entirely within one class, in original prototype order.
// Each active tier mask has a different normalization. Both the center
// and the radius refer to already normalized prototypes, so the query is
// exactly the same weighted float32 query as in AddPrototypeColumns.
// SpherePlan couples the validated table and its per-mask pruning bounds.
type SpherePlan struct {
	space  SphereSpace
	class  []int
	offset []int
	tier   [8]sphereTier
}

type sphereTier struct {
	center         []float32
	radius, margin []float64
}

const maxGoSphereTiles = 2048

// Compile declines invalid or insufficiently separated tables. Callers
// must use the exact dense projection if no pruning plan is available.
func (m SphereSpace) Compile() *SpherePlan {
	d := m.Width
	if d != 64 && d != 128 && d != 256 || m.Count <= 512 || m.Count > maxGoSphereTiles*SphereTile ||
		len(m.Offsets) < 2 || len(m.Offsets) > 65 || m.Offsets[0] != 0 || m.Offsets[len(m.Offsets)-1] != m.Count ||
		len(m.Columns) != d*m.Count {
		return nil
	}
	for i := 1; i < len(m.Offsets); i++ {
		if m.Offsets[i] < m.Offsets[i-1] {
			return nil
		}
	}
	g := &SpherePlan{space: m}
	for c := 0; c < len(m.Offsets)-1; c++ {
		g.class = append(g.class, len(g.offset))
		for j := m.Offsets[c]; j < m.Offsets[c+1]; j += SphereTile {
			g.offset = append(g.offset, j)
		}
	}
	tiles := len(g.offset)
	if tiles > maxGoSphereTiles {
		return nil
	}
	g.class = append(g.class, tiles)
	g.offset = append(g.offset, m.Count)
	// For finite operands bounded by 2^16 and inverse norms at most
	// 10^6, neither a raw dot, a scaled score nor a center dot can
	// overflow float32, even with 256 active dimensions.
	for _, v := range m.Columns {
		if !(v >= -65536 && v <= 65536) {
			return nil
		}
	}
	any := false
	for mask := 1; mask < 1<<(d/64); mask += 2 {
		norms := m.Inverse[mask]
		if len(norms) != m.Count {
			return nil
		}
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
			var distances [SphereTile]float64
			var centerNorm float64
			for k := 0; k < d; k++ {
				if mask&(1<<(k/64)) == 0 {
					continue
				}
				row := m.Columns[k*m.Count+start : k*m.Count+end]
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
			*t = sphereTier{}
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
func (g *SpherePlan) useful(t *sphereTier, d int) bool {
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
func (g *SpherePlan) Score(q []float32, mask int, invDA float32, sims []float32, ids []int) bool {
	if g == nil || len(ids) < len(sims) || len(q) != g.space.Width {
		return false
	}
	m := &g.space
	if mask < 1 || mask >= 16 || mask&1 == 0 || !(invDA >= 1e-6 && invDA <= 1e6) {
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
	AddPrototypeColumns(candidates, q, t.center, tiles, 0)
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
	if excluded < m.Count/8 {
		return false
	}
	var input Query
	if !input.Prepare(q, m.Columns, m.Count) {
		return false
	}
	norms := m.Inverse[mask]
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
			for m.Offsets[c+1] <= p {
				c++
			}
			limit := min(end, m.Offsets[c+1])
			for ; p < limit; p++ {
				sim := x[p-start] * invDA * norms[p]
				if sim > sims[c] {
					sims[c], ids[c] = sim, p-m.Offsets[c]
				}
			}
		}
	}
	return true
}
