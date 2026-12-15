package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// Independently trained replicas vote on the same observation. Require
// an odd count so each band and the median score have a unique majority.
const maxRankReplicas = 5

type rankBundle []byte

// rankHeader verifies the outer frame before allocating any tree data.
// The nested forest decoder verifies each member's format and checksum.
func rankHeader(data []byte, magic string) (rankBundle, int) {
	if len(data) < 12+sha256.Size || len(data) > 4<<20 || string(data[:8]) != magic {
		return nil, 0
	}
	b := data[:len(data)-sha256.Size]
	h := sha256.Sum256(b)
	if !bytes.Equal(data[len(b):], h[:]) {
		return nil, 0
	}
	n := binary.LittleEndian.Uint32(b[8:])
	if n == 0 || n > maxRankReplicas || n%2 == 0 {
		return nil, 0
	}
	return b[12:], int(n)
}

func (b *rankBundle) next(magic string, width int) *httpForest {
	if len(*b) < 4 {
		return nil
	}
	size := binary.LittleEndian.Uint32(*b)
	data := (*b)[4:]
	if size > uint32(len(data)) {
		return nil
	}
	f, err := decodeForest(data[:size], magic, width, width, width > 255)
	if err != nil {
		return nil
	}
	*b = data[size:]
	return f
}
