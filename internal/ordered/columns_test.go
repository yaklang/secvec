package ordered

import (
	"math"
	"math/rand"
	"testing"
)

func TestColumnOrder(t *testing.T) {
	r := rand.New(rand.NewSource(1287))
	edge := [...]uint32{0, 0x80000000, 1, 0x80000001, 0x7f7fffff, 0xff7fffff, 0x00800000, 0x7fc00005, 0x3f800001, 0x3f000000, 0x3f7fffff}
	value := func() float32 {
		if r.Intn(8) == 0 {
			return math.Float32frombits(edge[r.Intn(len(edge))])
		}
		return 2*r.Float32() - 1
	}
	for round := 0; round < 4096; round++ {
		n := round % 258
		start := round%5 + 1
		var table [5][265]float32
		var row [5][]float32
		var w [4]float32
		for i := range w {
			w[i] = value()
		}
		for j := range table {
			lo := (j + start) % 5
			row[j] = table[j][lo : lo+n : lo+n]
			for i := range row[j] {
				row[j][i] = value()
			}
		}
		var actual [265]float32
		for i := range actual {
			actual[i] = value()
		}
		want := actual
		check := func() {
			t.Helper()
			for i, v := range want {
				if math.Float32bits(actual[i]) != math.Float32bits(v) {
					t.Fatalf("round %d offset %d got %x want %x", round, i, math.Float32bits(actual[i]), math.Float32bits(v))
				}
			}
		}
		dst := actual[start : start+n : start+n]
		Add4(dst, row[0], row[1], row[2], row[3], &w)
		for j, v := range w {
			for i, x := range row[j] {
				want[start+i] += v * x
			}
		}
		check()
		x := value()
		Add1(dst, row[4], x)
		for i, v := range row[4] {
			want[start+i] += x * v
		}
		check()
	}
}
