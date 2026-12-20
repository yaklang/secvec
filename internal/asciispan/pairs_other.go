//go:build !arm64 || purego || race

package asciispan

const pairBlocks = false

func scanPairs(*Pairs, []byte) (int, uint32) { return 0, 0 }
