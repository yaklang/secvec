//go:build race || purego || (!arm64 && (!amd64 || amd64.v3))

package fieldpool

// Add updates each coordinate in field order.
func Add(dst *[120]float32, field *[128]float32, window *[8]float32, weight float32) {
	accumulate(dst, field, window, weight)
}

// Scale normalizes all 120 coordinates after folding the last field.
func Scale(dst *[120]float32, inv float32) {
	for j := range dst {
		dst[j] *= inv
	}
}
