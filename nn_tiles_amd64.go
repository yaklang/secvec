//go:build cgo && amd64 && secvec_avx2_tiles

package secvec

// The opt-in tiles also require runtime AVX2 and FMA support. They do
// not change the target CPU of the rest of the inference code.

// #cgo CFLAGS: -DSV_ENABLE_AVX2_TILES=1
import "C"
