//go:build !purego && !race

package asciispan

const pairBlocks = true

//go:noescape
func scanPairs(p *Pairs, data []byte) (n int, hits uint32)
