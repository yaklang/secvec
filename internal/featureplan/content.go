package featureplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

var CompactColumns = [...]uint8{
	0, 1, 2, 3, 4, 8, 9, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 29, 30,
	40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
	56, 57, 58, 59, 60, 61, 62, 63, 72, 73, 74, 75, 76, 77, 78, 79,
	80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91,
}

var NormalizedColumns = [...]uint8{
	0, 1, 2, 3, 8, 9, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
	72, 75, 81, 87, 40, 41, 42, 43, 44, 47, 74, 76, 77, 78, 79, 80, 73, 19,
}

// DecodeContent validates the exact training column order as well as the weights.
func DecodeContent[S ~[20]float32](b []byte, magic string, layout []uint8, bias *S, weights *[len(CompactColumns)][3]S) (uint32, error) {
	invalid := errors.New("secvec: invalid content classifier")
	n := len(layout)
	const outputs = 20
	size := 16 + n + 4*outputs*(1+n*3)
	le := binary.LittleEndian
	if n == 0 || n > len(CompactColumns) || len(b) != size+sha256.Size || string(b[:8]) != magic || int(le.Uint16(b[8:])) != n || int(le.Uint16(b[10:])) != outputs || !bytes.Equal(b[16:16+n], layout) {
		return 0, invalid
	}
	digest := sha256.Sum256(b[:size])
	mask := le.Uint32(b[12:])
	if !bytes.Equal(digest[:], b[size:]) || mask == 0 || mask>>outputs != 0 {
		return 0, invalid
	}
	b = b[16+n : size]
	read := func(v *S) bool {
		for j := range *v {
			x := math.Float32frombits(le.Uint32(b))
			if !(x >= -1e6 && x <= 1e6) {
				return false
			}
			(*v)[j] = x
			b = b[4:]
		}
		return true
	}
	if !read(bias) {
		return 0, invalid
	}
	for i := range layout {
		for j := range weights[i] {
			if !read(&weights[i][j]) {
				return 0, invalid
			}
		}
	}
	return mask, nil
}
