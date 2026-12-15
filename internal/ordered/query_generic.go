//go:build purego || race || !arm64

package ordered

const querySIMD = false

func query16(dst, table *float32, offset *uint32, weights *float32, n, rows int) {
	panic("unreachable")
}
