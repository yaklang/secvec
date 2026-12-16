package fieldpool

import (
	"math"
	"math/rand"
	"testing"
)

func TestAddBits(t *testing.T) {
	r := rand.New(rand.NewSource(271))
	// Include the 8 overwritten coordinates, hidden key coordinates and
	// sentinels before/after the destination. Vary all three alignments.
	edge := [...]uint32{0x80000000, 1, 0x80000001, 0x7f7fffff, 0xff7fffff, 0x00800000, 0, 0x7fc00001, 0x3f800001, 0x3f000000, 0x3f7fffff}
	value := func() float32 {
		if r.Intn(8) == 0 {
			return math.Float32frombits(edge[r.Intn(len(edge))])
		}
		return 2*r.Float32() - 1
	}
	for i := 0; i < 4096; i++ {
		var src [132]float32
		var win [12]float32
		var got [128]float32
		for j := range got {
			got[j] = value()
		}
		want := got
		lo := i%4 + 1
		f := (*[128]float32)(src[i/4%4:])
		w := (*[8]float32)(win[i/16%4:])
		for j := 0; j < 4; j++ {
			for d := range f {
				f[d] = value()
			}
			for d := range w {
				w[d] = value()
			}
			weight := r.Float32()
			if j == 0 {
				weight = math.Float32frombits(edge[i%len(edge)])
			}
			Add((*[120]float32)(got[lo:]), f, w, weight)
			accumulate((*[120]float32)(want[lo:]), f, w, weight)
			for d := range got {
				a, b := math.Float32bits(got[d]), math.Float32bits(want[d])
				if a != b {
					t.Fatalf("trial=%d field=%d dim=%d got=%08x want=%08x", i, j, d-lo, a, b)
				}
			}
		}
	}
}

func BenchmarkAdd(b *testing.B) {
	var dst [120]float32
	var src [128]float32
	var win [8]float32
	for i := range src {
		src[i] = float32(i) * .01
	}
	b.Run("scalar", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			accumulate(&dst, &src, &win, .875)
		}
	})
	b.Run("platform", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			Add(&dst, &src, &win, .875)
		}
	})
}

func TestScaleBits(t *testing.T) {
	r := rand.New(rand.NewSource(128))
	for i := 0; i < 4096; i++ {
		var want [128]float32
		for j := range want {
			want[j] = math.Float32frombits(r.Uint32())
		}
		got := want
		off := i % 9
		inv := 1 / (0.0001 + r.Float32()*128)
		Scale((*[120]float32)(got[off:]), inv)
		for j := off; j < off+120; j++ {
			want[j] *= inv
		}
		for j := range got {
			if math.Float32bits(got[j]) != math.Float32bits(want[j]) {
				t.Fatalf("trial=%d slot=%d got=%x want=%x", i, j, math.Float32bits(got[j]), math.Float32bits(want[j]))
			}
		}
	}
}
