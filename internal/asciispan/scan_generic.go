//go:build purego || race || (!arm64 && (!amd64.v3 || !secvec_avx2_spans))

package asciispan

const blockSize = 0

func scanBlocks(*Table, []byte) (int, uint16) { return 0, 0 }
