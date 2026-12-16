//go:build !arm64 || purego || race

package httpwalk

const native = false

func accumulate(*Block, *float32, float64, *Block, uintptr) float64 {
	panic("unreachable")
}
