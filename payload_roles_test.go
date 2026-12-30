package secvec

import (
	"crypto/sha256"
	"encoding/binary"
)

func rankSeal(b []byte) []byte {
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

func roleSet(members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("SVPRNK02"), uint32(len(members)))
	for _, f := range members {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return rankSeal(b)
}
