// Package fieldpool accumulates one HTTP field in classifier order. The
// eight window coordinates replace the corresponding local sketch, and the
// eight key coordinates at the end are never pooled.
package fieldpool

func accumulate(dst *[120]float32, field *[128]float32, window *[8]float32, weight float32) {
	for i, x := range field[:48] {
		dst[i] += weight * x
	}
	for i, x := range window {
		dst[48+i] += weight * x
	}
	for i, x := range field[56:120] {
		dst[56+i] += weight * x
	}
}
