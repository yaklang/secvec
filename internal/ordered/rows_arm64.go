//go:build !purego && !race

package ordered

import (
	"bytes"
	"unsafe"
)

// Rows is a read-only blocked transpose of complete groups of 16 rows.
// The model's slice can be replaced or modified by a custom trainer.
// Always compare the current operands (including signed zero) with the
// original bits before using a tile.
type Rows struct {
	cols   int
	source []float32
	packed []float64
}

func rowBytes(x []float32) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(x))), len(x)*4)
}

func Pack(weights []float32, rows, cols int) *Rows {
	rows &^= 15
	if rows < 16 || cols < 1 || cols > 256 || rows > (64<<10)/cols || rows > len(weights)/cols {
		return nil
	}
	size := rows * cols
	p := &Rows{cols: cols, source: append([]float32(nil), weights[:size]...), packed: make([]float64, size)}
	for i := 0; i < rows; i += 16 {
		for j := 0; j < cols; j++ {
			for lane := 0; lane < 16; lane++ {
				p.packed[i*cols+j*16+lane] = float64(weights[(i+lane)*cols+j])
			}
		}
	}
	return p
}

// VerifiedRows is valid only within the current batch. The caller must
// finish the batch before mutating a model or using it for training.
type VerifiedRows struct{ p *Rows }

func (p *Rows) Verify(weights []float32) VerifiedRows {
	if p != nil && len(weights) >= len(p.source) && bytes.Equal(rowBytes(weights[:len(p.source)]), rowBytes(p.source)) {
		return VerifiedRows{p}
	}
	return VerifiedRows{}
}

func (v VerifiedRows) Dense(dst []float64, base int, x []float64) int {
	p := v.p
	if p == nil || p.cols != len(x) || base < 0 || base&15 != 0 {
		return 0
	}
	n := len(dst) &^ 15
	if n == 0 || base > len(p.source)/p.cols-n {
		return 0
	}
	start := base * p.cols
	dense16(&dst[0], &p.packed[start], &x[0], p.cols, n)
	return n
}

//go:noescape
func dense16(dst, weights, x *float64, n, rows int)
