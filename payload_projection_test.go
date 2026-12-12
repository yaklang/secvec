package secvec

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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
			var dst [TransitionDimCount]float32
			projectSyntaxSpectrum(&counts, total, nil, dst[:])
			for i, mask := range hadamard36Masks {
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

func TestScalarAndStreamingSketchBits(t *testing.T) {
	p := getRulesEngine().prog
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	rng := rand.New(rand.NewSource(74))
	var raw [512]byte
	for n := 0; n <= len(raw); n++ {
		rng.Read(raw[:n])
		if _, err := p.ScanStream(raw[:n], 0, ragel.StreamOptions{EnableSketch12: true}, sc); err != nil {
			t.Fatal(err)
		}
		var v [SketchDimCount]float32
		fillNgramSketch12(raw[:n], &v)
		for i, x := range v {
			if math.Float32bits(x) != math.Float32bits(sc.Stats.RawSketch12[i]) {
				t.Fatalf("n=%d bucket=%d", n, i)
			}
		}
	}
}
