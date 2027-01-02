package ordered

// MaxWidth is the largest sparse row seen by the ordered query kernels.
const MaxWidth = 256

// The reference head also resolves close calls from the native kernel.
// Work across independent rows so each accumulator sees the original
// input order, including its initial bias. Splitting a dot product into
// partial sums would change the last bits of close scores.

// AddSparseRows visits the nonzero columns of each row. A tiered input
// can expose only a prefix of a wider model, hence the explicit stride.
func AddSparseRows(dst []float64, weights []float32, stride int, x []float64) {
	var columns [MaxWidth]int
	n := 0
	for j, v := range x {
		if v != 0 {
			columns[n] = j
			n++
		}
	}
	if n == 0 {
		return
	}
	i := 0
	for ; i+4 <= len(dst); i += 4 {
		w := weights[i*stride:]
		w0 := w[:len(x)]
		w1 := w[stride : stride+len(x)]
		w2 := w[2*stride : 2*stride+len(x)]
		w3 := w[3*stride : 3*stride+len(x)]
		a, b, c, d := dst[i], dst[i+1], dst[i+2], dst[i+3]
		for _, j := range columns[:n] {
			v := x[j]
			a += float64(w0[j]) * v
			b += float64(w1[j]) * v
			c += float64(w2[j]) * v
			d += float64(w3[j]) * v
		}
		dst[i], dst[i+1], dst[i+2], dst[i+3] = a, b, c, d
	}
	for ; i < len(dst); i++ {
		w := weights[i*stride : i*stride+len(x)]
		a := dst[i]
		for _, j := range columns[:n] {
			a += float64(w[j]) * x[j]
		}
		dst[i] = a
	}
}

// AddDenseRows applies a row-major matrix to a full hidden layer.
func AddDenseRows(dst []float64, weights []float32, x []float64) {
	n := len(x)
	for len(dst) >= 8 {
		w0, w1 := weights[:n], weights[n:2*n]
		w2, w3 := weights[2*n:3*n], weights[3*n:4*n]
		w4, w5 := weights[4*n:5*n], weights[5*n:6*n]
		w6, w7 := weights[6*n:7*n], weights[7*n:8*n]
		a, b, c, d := dst[0], dst[1], dst[2], dst[3]
		e, f, g, h := dst[4], dst[5], dst[6], dst[7]
		for j, v := range x {
			a += float64(w0[j]) * v
			b += float64(w1[j]) * v
			c += float64(w2[j]) * v
			d += float64(w3[j]) * v
			e += float64(w4[j]) * v
			f += float64(w5[j]) * v
			g += float64(w6[j]) * v
			h += float64(w7[j]) * v
		}
		dst[0], dst[1], dst[2], dst[3] = a, b, c, d
		dst[4], dst[5], dst[6], dst[7] = e, f, g, h
		dst, weights = dst[8:], weights[8*n:]
	}
	for i, a := range dst {
		w := weights[i*n : (i+1)*n]
		for j, v := range x {
			a += float64(w[j]) * v
		}
		dst[i] = a
	}
}

// AddPrototypeColumns applies a sparse query to one block of prototype
// scores. Combine four nonzero columns per pass over dst, keeping the
// original dimension order for every score, including in the tail.
func AddPrototypeColumns(dst, query, table []float32, stride, start int) {
	var offset [4]int
	var weight [4]float32
	n, width := 0, len(dst)
	for dim, w := range query {
		if w == 0 {
			continue
		}
		offset[n], weight[n] = dim*stride+start, w
		n++
		if n < len(offset) {
			continue
		}
		n = 0
		a, b, c, d := offset[0], offset[1], offset[2], offset[3]
		p, q := table[a:a+width], table[b:b+width]
		r, s := table[c:c+width], table[d:d+width]
		Add4(dst, p, q, r, s, &weight)
	}
	for j, w := range weight[:n] {
		off := offset[j]
		Add1(dst, table[off:off+width], w)
	}
}
