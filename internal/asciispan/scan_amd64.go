//go:build !purego && !race && amd64.v3 && secvec_avx2_spans

package asciispan

// The v3 runtime requires OS-enabled AVX2. Keep gather opt-in until it
// has also been benchmarked on native x86 hardware.
const blockSize = 32

//go:noescape
func scanBlocks(t *Table, data []byte) (n int, flags uint16)
