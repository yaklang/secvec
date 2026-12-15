//go:build minirehs_regions

package secvec

import "sync"

// Enumerate the bounded set of one to four decimal digits, including
// leading zeroes. A four-byte scalar has at most two trigrams and one
// four-gram. Store the exact nonzero entries after collisions and L2
// normalization. The shared table uses 261 KiB independently of N and K.
type shortDecimal struct {
	entropy, repeat float32
	weight          [3]float32
	bucket          [3]uint8
}

var decimalRows = sync.OnceValue(func() *[11111]shortDecimal {
	rows := new([11111]shortDecimal)
	var digits [4]byte
	for i := 1; i < len(rows); i++ {
		n := 0
		for key := i; key != 0; key = (key - 1) / 10 {
			n++
			digits[4-n] = '0' + byte((key-1)%10)
		}
		var v PVec2x
		projectScalar(digits[4-n:], cleanNumber, &v)
		d := &rows[i]
		d.entropy, d.repeat = v[DimShannonEntropy], v[DimRepeatRunRatio]
		j := 0
		for k, x := range v[SketchDimStart : SketchDimStart+SketchDimCount] {
			if x != 0 {
				d.weight[j], d.bucket[j] = x, uint8(SketchDimStart+k)
				j++
			}
		}
	}
	return rows
})

// Import the uniform digit-to-digit spectrum from the same transform
// used for longer scalars. Width one has no transitions.
var digitSpectrum = sync.OnceValue(func() (out [TransitionDimCount]float32) {
	writePackedSpectrum(hadamard36Packed[synDigit*6+synDigit], 1, 1, out[:])
	return out
})

func projectDecimal(raw []byte, v *PVec2x) bool {
	if len(raw) == 0 || len(raw) > 4 {
		return false
	}
	key := 0
	for _, b := range raw {
		if b-'0' > 9 {
			return false
		}
		key = 10*key + int(b-'0') + 1
	}
	row := &decimalRows()[key]
	v[DimNumericPurity], v[DimPayloadLenLog] = 1, scalarLenLog[len(raw)]
	v[DimShannonEntropy], v[DimRepeatRunRatio] = row.entropy, row.repeat
	if len(raw) > 1 {
		s := digitSpectrum()
		copy(v[TransitionDimStart:SketchDimStart], s[:])
	}
	for i, x := range row.weight {
		if x == 0 {
			break
		}
		v[row.bucket[i]] = x
	}
	return true
}

// A clean unsigned integer has no syntax window, risk, or evidence.
// These are the only nonzero global inputs. Preserve the arrival order
// of the three running sums just as in HTTPGlobalVector.observe.
func (g *HTTPGlobalVector) observeDecimal(v *PVec2x) {
	g[DimNumericPurity] = max(g[DimNumericPurity], v[DimNumericPurity])
	g[DimPayloadLenLog] = max(g[DimPayloadLenLog], v[DimPayloadLenLog])
	g[DimShannonEntropy] = max(g[DimShannonEntropy], v[DimShannonEntropy])
	g[DimRepeatRunRatio] = max(g[DimRepeatRunRatio], v[DimRepeatRunRatio])
	g[48] += v[DimNumericPurity]
	g[54] += v[DimPayloadLenLog]
	g[55] += v[DimShannonEntropy]
}
