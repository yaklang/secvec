//go:build !purego && !race

package asciispan

const blockSize = 16

//go:noescape
func scanBlocks(t *Table, data []byte) (n int, flags uint16)
