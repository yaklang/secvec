package ordered

import (
	"math"
	"math/rand"
	"testing"
)

func TestPreparedQueryRanges(t *testing.T) {
	r := rand.New(rand.NewSource(873))
	var q Query
	if q.Prepare(make([]float32, 257), nil, 1) || q.Prepare([]float32{1, 2}, make([]float32, 15), 8) || q.Prepare(nil, nil, 1<<22+1) {
		t.Fatal("invalid prototype matrix accepted")
	}
	const cols = 256
	for _, stride := range []int{1, 15, 16, 17, 32, 47, 237, 512, 1031} {
		table := make([]float32, stride*cols)
		for i := range table {
			table[i] = r.Float32()*2 - 1
		}
		for trial := 0; trial < 64; trial++ {
			var x [cols]float32
			for i := range x {
				if trial == 1 || (trial > 1 && r.Intn(trial) == 0) {
					x[i] = r.Float32()*2 - 1
				}
			}
			if !q.Prepare(x[:], table, stride) {
				t.Fatal("valid query rejected")
			}
			start := r.Intn(stride)
			n := stride - start
			if trial%3 == 0 {
				n = r.Intn(n + 1)
			}
			got := make([]float32, n+2)
			for i := range got {
				got[i] = r.Float32()*2 - 1
			}
			ref := append([]float32(nil), got...)
			for k, v := range x {
				if v != 0 {
					for i := 0; i < n; i++ {
						ref[i+1] += v * table[k*stride+start+i]
					}
				}
			}
			q.Add(got[1:n+1:n+1], start)
			for i, v := range ref {
				if math.Float32bits(v) != math.Float32bits(got[i]) {
					t.Fatalf("trial %d stride %d start %d length %d row %d", trial, stride, start, n, i)
				}
			}
		}
	}
}
