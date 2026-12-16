// Package ordered contains kernels that vectorize independent results.
// A single score always visits its nonzero columns in source order.
package ordered

// Add4 applies four weights to the same range of prototype scores.
func Add4(dst, a, b, c, d []float32, w *[4]float32) {
	n := len(dst)
	a, b, c, d = a[:n], b[:n], c[:n], d[:n]
	i := 0
	if vectorColumns && n >= 16 {
		i = n &^ 15
		columns(&dst[0], &a[0], &b[0], &c[0], &d[0], w, i)
	}
	w0, w1, w2, w3 := w[0], w[1], w[2], w[3]
	for ; i < n; i++ {
		dst[i] = dst[i] + w0*a[i] + w1*b[i] + w2*c[i] + w3*d[i]
	}
}

// Add1 handles the last one to three nonzero columns without introducing
// dummy multiplications or another reduction.
func Add1(dst, a []float32, w float32) {
	n := len(dst)
	a = a[:n]
	i := 0
	if vectorColumns && n >= 16 {
		i = n &^ 15
		column(&dst[0], &a[0], i, w)
	}
	for ; i < n; i++ {
		dst[i] += w * a[i]
	}
}
