package secvec_tests

import (
	"math"
	"math/rand"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/ordered"
)

func BenchmarkPurePayloadHead(b *testing.B) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	raw := []byte("inventory totals by region, updated daily at midnight")
	v := secvec.EmbedPayload2x(raw)
	b.Run("neural", func(b *testing.B) {
		b.ReportAllocs()
		var out [64]float64
		for i := 0; i < b.N; i++ {
			if _, ok := m.PortableLogitsInto(v[:], out[:m.DeepV3.OutClasses]); !ok {
				b.Fatal("invalid neural head")
			}
		}
	})
	b.Run("lexical", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = m.ProjectResidual(raw)
		}
	})
}

func TestHeadRowOrder(t *testing.T) {
	r := rand.New(rand.NewSource(71))
	for _, width := range []int{0, 1, 7, 64, 127, secvec.DimPVec4x} {
		x := make([]float64, width)
		for i := range x {
			if i%3 == 0 || i == width-1 {
				x[i] = r.NormFloat64()
			}
		}
		for _, rows := range []int{0, 1, 3, 4, 7, 8, 9, 16, 29, 48} {
			for _, stride := range []int{width, width + 13} {
				w := make([]float32, rows*stride)
				for i := range w {
					w[i] = float32(r.NormFloat64())
				}
				got, want := make([]float64, rows), make([]float64, rows)
				for i := range got {
					got[i] = r.NormFloat64()
					a := got[i]
					for j, v := range x {
						a += float64(w[i*stride+j]) * v
					}
					want[i] = a
				}
				if stride == width {
					ordered.AddDenseRows(got, w, x)
				} else {
					ordered.AddSparseRows(got, w, stride, x)
				}
				for i := range got {
					if math.Float64bits(got[i]) != math.Float64bits(want[i]) {
						t.Fatalf("width=%d stride=%d rows=%d row=%d got=%g want=%g", width, stride, rows, i, got[i], want[i])
					}
				}
			}
		}
	}
}

// A single active hidden coordinate makes the expected cosine for every
// center explicit. Vary the winning center on both sides of a block edge.
func TestSubCenterBlocks(t *testing.T) {
	const classes = 19
	h := 1 / (1 + math.Exp(-1))
	unit := h * (1 / math.Sqrt(1e-8+h*h))
	for _, k := range []int{0, 1, 2, 3, 5, 7, 47, 48, 49, 97} {
		m, err := secvec.DefaultPayloadModel()
		if err != nil {
			t.Fatal(err)
		}
		v := m.DeepV3
		v.InputDim, v.Hidden1, v.Hidden2, v.OutClasses = 2, 1, 1, classes
		v.CrossRank, v.CrossV, v.CrossU, v.CrossB = 0, nil, nil, nil
		v.W1, v.B1 = []float32{1, 2}, []float32{0}
		v.W2, v.B2 = []float32{0}, []float32{0}
		v.W3, v.B3 = make([]float32, classes), make([]float32, classes)
		v.SubCenters, v.CosAlpha, v.CosScale, v.SubUnit = k, .5, 2, make([]float32, classes*k)
		for i := range v.B3 {
			v.B3[i] = float32(i - 5)
			if k != 0 {
				j := (i * 17) % k
				v.SubUnit[i*k+j] = float32(classes-i) / 32
			}
		}
		for _, n := range []int{0, 1, 8, 11, classes} {
			var out [classes + 1]float64
			out[n] = 123
			got, ok := m.PortableLogitsInto([]float32{1}, out[:n])
			if !ok {
				t.Fatal("failed neural projection")
			}
			best := float32(-1)
			for c, y := range out[:n] {
				want := float64(v.B3[c])
				if k != 0 {
					// The center score is rounded before the class reduction.
					dot := float64(float64(classes-c) / 32 * unit)
					want = .5*want + dot
					best = max(best, float32(dot))
				}
				if y != want {
					t.Fatalf("centers=%d outputs=%d class=%d got=%g want=%g", k, n, c, y, want)
				}
			}
			if got != best || out[n] != 123 {
				t.Fatalf("centers=%d outputs=%d best=%g want=%g tail=%g", k, n, got, best, out[n])
			}
		}
	}
}

func TestBatchRowsAndRepeatedVectorsAreLocal(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	items := [9]secvec.PVec2x{}
	items[0] = secvec.EmbedPayload2xString("catalogue for the autumn sale")
	items[1], items[2], items[4], items[8] = items[0], items[0], items[0], items[0]
	items[2][79] = math.Float32frombits(1 << 31)
	items[3] = secvec.EmbedPayload2xString("order 11882")
	items[6][19] = 1
	var zero secvec.PVec2x
	negativeZero := zero
	negativeZero[127] = math.Float32frombits(1 << 31)
	if zero.SameBits(&negativeZero) {
		t.Fatal("signed zero collapsed")
	}
	out := make([]secvec.Prediction, len(items))
	for i := 0; i < 4; i++ {
		switch i {
		case 1:
			m.DeepV3.W2[0] += 8
		case 2:
			m.DeepV3.W3[10] -= 3
		case 3:
			m.DeepV3.SubUnit[31] += 4
		}
		if !m.PredictPortableBatchInto(items[:], out) {
			t.Fatal("batch rejected")
		}
		for j := range items {
			want := m.PredictPortable(items[j][:], false)
			if !reflect.DeepEqual(out[j], want) {
				t.Fatalf("change %d vector %d", i, j)
			}
		}
	}
}
