package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

func rankFixture(feature byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVPRNK01"), 184)
	b = le.AppendUint16(b, 1)
	for _, f := range []float64{.25, -.75, 0, 1.25} {
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	b = append(b, 3, feature, 1, 2)
	b = le.AppendUint64(b, math.Float64bits(.5))
	for _, f := range []float64{-1, 1} {
		b = append(b, 255, 0, 0)
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	digest := sha256.Sum256(b)
	return append(b, digest[:]...)
}
