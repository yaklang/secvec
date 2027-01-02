package secvec_tests

import (
	"bytes"
	"encoding/hex"
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

func TestHexNibbleValueAndValidity(t *testing.T) {
	for i := 0; i < 256; i++ {
		c := byte(i)
		var want [1]byte
		_, err := hex.Decode(want[:], []byte{'0', c})
		if v, ok := decodedNibble(c); v != want[0] || ok != (err == nil) || nibbleDigit(c) != ok {
			t.Fatalf("byte %#x: value=%d valid=%t grammar=%t, want value=%d valid=%t", c, v, ok, nibbleDigit(c), want[0], err == nil)
		}
	}
}

func TestHexScalarGateAlphabet(t *testing.T) {
	for _, n := range []int{31, 32, 33, 35, 36, 37, 39, 40, 41, 63, 64, 65} {
		for _, sample := range []byte{'A', '0'} {
			raw := bytes.Repeat([]byte{sample}, n)
			if n == 36 {
				raw[8], raw[13], raw[18], raw[23] = '-', '-', '-', '-'
			}
			for j, old := range raw {
				for b := 0; b < 256; b++ {
					raw[j] = byte(b)
					valid := n == 32 || n == 36 || n == 40 || n == 64
					digit := false
					for k, c := range raw {
						if n == 36 && (k == 8 || k == 13 || k == 18 || k == 23) {
							valid = valid && c == '-'
							continue
						}
						valid = valid && nibbleDigit(c)
						digit = digit || '0' <= c && c <= '9'
					}
					if hexTerminal(raw) != (valid && (n == 36 || digit)) {
						t.Fatalf("n=%d at=%d byte=%02x", n, j, b)
					}
				}
				raw[j] = old
			}
		}
	}
}

func TestLocalEntropyFirstSeenOrder(t *testing.T) {
	spec := ragel.DistributionSpec{RollupSpec: ragel.RollupSpec{MaxWidth: 2049, Window: 24}, AdaptiveAfter: 512, Divisor: 32}
	for j := range spec.Symbols {
		spec.Symbols[j].Class = 1
	}
	dist, err := ragel.CompileDistribution(spec)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(95))
	for _, n := range []int{47, 48, 59, 60, 64, 72, 511, 512, 513, 2049} {
		for i := 0; i < 256; i++ {
			b := make([]byte, n)
			for j := range b {
				b[j] = byte(rng.Intn(i + 1))
			}
			step := 12
			if n > 512 {
				step = n / 32
			}
			low, high := 8., 0.
			for j := 0; j+24 <= len(b); j += step {
				var counts [256]int
				var order []byte
				for _, x := range b[j : j+24] {
					if counts[x] == 0 {
						order = append(order, x)
					}
					counts[x]++
				}
				var sum float64
				for _, x := range order {
					if counts[x] > 1 {
						sum += float64(counts[x]) * math.Log2(float64(counts[x]))
					}
				}
				h := max(0., math.Log2(24)-sum*(1./24.))
				low, high = min(low, h), max(high, h)
			}
			var want float32
			if n >= 48 && high > low {
				want = projector.Clamp((high - low) / 5)
			}
			if got := projector.Clamp(dist.Project(b).Spread / 5); math.Float32bits(got) != math.Float32bits(want) {
				t.Fatalf("n=%d alphabet=%d got=%g want=%g", n, i+1, got, want)
			}
		}
	}
}
