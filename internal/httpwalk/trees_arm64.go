//go:build !purego && !race

package httpwalk

const native = true

//go:noescape
func accumulate(first *Block, v *float32, sum float64, last *Block, mask uintptr) float64
