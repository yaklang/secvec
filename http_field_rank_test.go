//go:build minirehs_regions

package secvec

import (
	"crypto/sha256"
)

func fieldSeal(data []byte) []byte {
	sum := sha256.Sum256(data)
	return append(data[:len(data):len(data)], sum[:]...)
}
