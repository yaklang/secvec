//go:build !purego && !race

package ordered

const querySIMD = true

//go:noescape
func query16(dst, table *float32, offset *uint32, weights *float32, n, rows int)
