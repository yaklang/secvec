package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

func viewMember(feature uint16, bias float64) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVVROL01"), uint16(viewRankWidth))
	b = le.AppendUint16(b, 1)
	for _, v := range []float64{bias, -.5, 0, .5} {
		b = le.AppendUint64(b, math.Float64bits(v))
	}
	b = le.AppendUint16(append(b, 3), feature)
	b = le.AppendUint64(append(b, 1, 2), math.Float64bits(.5))
	for _, v := range []float64{-1, 1} {
		b = le.AppendUint16(b, httpParamLeaf)
		b = le.AppendUint64(append(b, 0, 0), math.Float64bits(v))
	}
	return rankSeal(b)
}

func viewSet(data ...[]byte) []byte {
	b := roleSet(data...)
	copy(b, "SVVRNK01")
	return rankSeal(b[:len(b)-sha256.Size])
}
