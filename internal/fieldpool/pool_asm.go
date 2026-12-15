//go:build !race && !purego && (arm64 || (amd64 && !amd64.v3))

package fieldpool

// Add updates each coordinate in field order. Go's arm64 multiply-add
// rounds once. Baseline amd64 rounds after each multiply and add.
//
//go:noescape
func Add(dst *[120]float32, field *[128]float32, window *[8]float32, weight float32)

// Scale normalizes all 120 coordinates after folding the last field.
//
//go:noescape
func Scale(dst *[120]float32, inv float32)
