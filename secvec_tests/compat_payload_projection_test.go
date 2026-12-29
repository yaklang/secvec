package secvec_tests

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPackedSpectrumAgainstSignedRows(t *testing.T) {
	rng := rand.New(rand.NewSource(73))
	for _, total := range []int{0, 1, 2, 31, 127, 128, 254, 255, 256, 257, 8191, 65535} {
		for trial := 0; trial < 128; trial++ {
			var counts [36]int
			if trial < len(counts) {
				counts[trial] = total
			} else {
				for left := total; left > 0; {
					n := 1 + rng.Intn(left)
					counts[rng.Intn(len(counts))] += n
					left -= n
				}
			}
			dst := secvec.TransitionSpectrum(counts, total)
			// Signed rows from the frozen 36-column feature schema, independent of the producer.
			for i, mask := range [...]uint64{0xd18b3462f, 0xa316a8c5f, 0x462d918bf, 0x8c5b2317d,
				0x2e747462d, 0x5ce868c5b, 0xb9d0518b7, 0x73a0e316d} {
				sum := 0
				for j, n := range counts {
					if mask&(1<<j) != 0 {
						sum += n
					} else {
						sum -= n
					}
				}
				want := float32(min(1.0, max(-1.0, float64(sum)*(1.5/float64(max(total, 1))))))
				if math.Float32bits(dst[i]) != math.Float32bits(want) {
					t.Fatalf("total=%d trial=%d row=%d got=%g want=%g", total, trial, i, dst[i], want)
				}
			}
		}
	}
}
