package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

func rankSeal(b []byte) []byte {
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

func roleMember(feature byte, width uint16, bias float64) []byte {
	b := rankFixture(feature)
	b = b[:len(b)-sha256.Size]
	copy(b, "SVPROL01")
	binary.LittleEndian.PutUint16(b[8:], width)
	binary.LittleEndian.PutUint64(b[12:], math.Float64bits(bias))
	return rankSeal(b)
}

func roleSet(members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("SVPRNK02"), uint32(len(members)))
	for _, f := range members {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return rankSeal(b)
}
