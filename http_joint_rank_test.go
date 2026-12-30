//go:build minirehs_regions

package secvec

import (
	"encoding/binary"
	"math"
)

func jointMember(feature uint16, bias, cut float64) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVJROL01"), 336)
	b = le.AppendUint16(b, 1)
	for _, f := range []float64{bias, cut, cut, cut} {
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	b = le.AppendUint16(append(b, 3), feature)
	b = le.AppendUint64(append(b, 1, 2), math.Float64bits(.5))
	for _, f := range []float64{-1, 1} {
		b = le.AppendUint16(b, 65535)
		b = le.AppendUint64(append(b, 0, 0), math.Float64bits(f))
	}
	return fieldSeal(b)
}
