package secvec

import (
	"math"
	"math/rand"
	"testing"
)

// Mix empty classes, ties across tiles, a partial tile, and more than
// one scratch-sized block. Each mask has a different normalization.
func syntheticSphereModel(d int) *Model {
	r := rand.New(rand.NewSource(716))
	m := &Model{InputDim: d, fastReady: true}
	for _, count := range []int{0, 257, 33, 129, 0, 223, 511, 0} {
		m.Classes = append(m.Classes, ClassEntry{})
		m.classProtoOff = append(m.classProtoOff, m.totalProtos)
		m.totalProtos += count
	}
	n := m.totalProtos
	m.classProtoOff = append(m.classProtoOff, n)
	m.protoColT = make([]float32, n*d)
	for j := 0; j < n; j++ {
		for k := 0; k < d; k++ {
			v := (r.Float32() - .5) * .002
			if k%64 == 0 {
				v += float32((j/16+1)%5-2) * .35
			}
			if j < 257 {
				v = .0625
			}
			m.protoColT[k*n+j] = v
		}
	}
	for mask := 1; mask < 1<<(d/64); mask += 2 {
		norms := make([]float32, n)
		for j := range norms {
			var sum float64
			for k := 0; k < d; k++ {
				if mask&(1<<(k/64)) != 0 {
					v := float64(m.protoColT[k*n+j])
					sum += v * v
				}
			}
			if sum > 0 {
				norms[j] = float32(1 / math.Sqrt(sum))
			}
		}
		m.protoInvNorm[mask] = norms
	}
	m.goSphere = m.planGoSpheres()
	return m
}

func checkSphereScores(t *testing.T, m *Model, q []float32, mask int, inv float32) bool {
	t.Helper()
	got := make([]float32, len(m.Classes))
	ids := make([]int, len(got))
	for c := range got {
		got[c] = -1
	}
	if !m.routedGoScores(q, mask, inv, got, ids) {
		return false
	}
	dots := make([]float32, m.totalProtos)
	addPrototypeColumns(dots, q, m.protoColT, m.totalProtos, 0)
	for c := range m.Classes {
		best, id := float32(-1), 0
		for j := m.classProtoOff[c]; j < m.classProtoOff[c+1]; j++ {
			score := dots[j] * inv * m.protoInvNorm[mask][j]
			if score > best {
				best, id = score, j-m.classProtoOff[c]
			}
		}
		if math.Float32bits(got[c]) != math.Float32bits(best) || ids[c] != id {
			t.Fatalf("mask %x class %d: got %08x/%d want %08x/%d", mask, c, math.Float32bits(got[c]), ids[c], math.Float32bits(best), id)
		}
	}
	return true
}

func TestGoSphereExactClassMaxima(t *testing.T) {
	r := rand.New(rand.NewSource(1558))
	for _, d := range []int{64, 128, 256} {
		m := syntheticSphereModel(d)
		for mask := 1; mask < 1<<(d/64); mask += 2 {
			routes := 0
			for trial := 0; trial < 64; trial++ {
				q := make([]float32, d)
				for k := range q {
					if mask&(1<<(k/64)) == 0 || (trial%4 == 0 && k != 0) {
						continue
					}
					q[k] = float32(r.NormFloat64())
				}
				q[0] += 1
				if checkSphereScores(t, m, q, mask, []float32{1, 1e-6, .0625, 1e6}[trial%4]) {
					routes++
				}
			}
			if routes == 0 {
				t.Fatalf("no routed queries for d=%d mask=%x", d, mask)
			}
		}
		q := make([]float32, d)
		for _, v := range []float32{float32(math.NaN()), float32(math.Inf(1)), 65537, -65537} {
			q[0] = v
			if checkSphereScores(t, m, q, 1, 1) {
				t.Fatal("unbounded query routed")
			}
		}
		m.protoColT[0] = float32(math.Inf(-1))
		if m.planGoSpheres() != nil {
			t.Fatal("nonfinite prototype accepted")
		}
	}
}

func TestGoSphereRejectsIndistinguishableTiles(t *testing.T) {
	m := syntheticSphereModel(128)
	for i := range m.protoColT {
		m.protoColT[i] = .125
	}
	for _, norms := range m.protoInvNorm {
		for i := range norms {
			norms[i] = 1
		}
	}
	if m.planGoSpheres() != nil {
		t.Fatal("identical prototypes should use exhaustive scoring")
	}
}
