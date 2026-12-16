package ordered

// Query holds the nonzero columns of one weighted input. Reuse the
// offsets across disjoint runs, not across inputs or matrix strides.
type Query struct {
	table       []float32
	stride, nnz int
	offset      [256]uint32
	weights     [256]float32
}

func (q *Query) Prepare(x, table []float32, stride int) bool {
	if len(x) > len(q.offset) || stride <= 0 || stride > 1<<22 || len(x) > len(table)/stride {
		return false
	}
	q.table, q.stride, q.nnz = table, stride, 0
	for i, v := range x {
		if v != 0 {
			q.offset[q.nnz] = uint32(i*stride) * 4
			q.weights[q.nnz] = v
			q.nnz++
		}
	}
	return true
}

// Add applies all columns in index order. A zero query is a no-op.
func (q *Query) Add(dst []float32, start int) {
	if q.nnz == 0 || len(dst) == 0 {
		return
	}
	if start < 0 || start > q.stride-len(dst) {
		panic("prototype range outside matrix")
	}
	if querySIMD && len(dst) >= 16 {
		rows := len(dst) &^ 15
		query16(&dst[0], &q.table[start], &q.offset[0], &q.weights[0], q.nnz, rows)
		dst = dst[rows:]
		if len(dst) == 0 {
			return
		}
		start += rows
	}
	j := 0
	if !querySIMD {
		for ; j+4 <= q.nnz; j += 4 {
			a, b := start+int(q.offset[j]>>2), start+int(q.offset[j+1]>>2)
			c, d := start+int(q.offset[j+2]>>2), start+int(q.offset[j+3]>>2)
			Add4(dst, q.table[a:], q.table[b:], q.table[c:], q.table[d:], (*[4]float32)(q.weights[j:]))
		}
	}
	for ; j < q.nnz; j++ {
		w := q.weights[j]
		a := start + int(q.offset[j]>>2)
		for i, v := range q.table[a : a+len(dst)] {
			dst[i] += w * v
		}
	}
}
