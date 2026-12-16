// Package asciispan finds an ASCII delimiter while collecting byte flags
// from the preceding span. Non-ASCII bytes share the classification of NUL.
package asciispan

const Stop uint16 = 1 << 15

// Table is immutable after construction. The two halves of the ASCII
// table are separate so a byte lookup can produce each half in parallel.
type Table struct {
	low, high [128]byte
	// The last byte index still permits a full dword gather.
	scalar [257]uint16
}

func New(class [256]uint16) *Table {
	t := new(Table)
	copy(t.scalar[:], class[:])
	for i, v := range class {
		if i < 128 {
			t.low[i], t.high[i] = byte(v), byte(v>>8)
		} else if v != class[0] {
			panic("asciispan: inconsistent non-ASCII class")
		}
	}
	return t
}

// Scan returns the length and union of flags before the first Stop byte.
// The caller owns that byte. The input is never retained.
func (t *Table) Scan(data []byte) (int, uint16) {
	var n int
	var flags uint16
	if blockSize != 0 && len(data) >= blockSize {
		n, flags = scanBlocks(t, data)
		if n < len(data)&^(blockSize-1) {
			return n, flags
		}
	}
	for n < len(data) {
		v := t.scalar[data[n]]
		if v&Stop != 0 {
			break
		}
		flags |= v
		n++
	}
	return n, flags
}

// Contains reports whether the input contains a stop byte.
func (t *Table) Contains(data []byte) bool {
	if blockSize != 0 && len(data) >= 32 {
		n, _ := t.Scan(data)
		return n < len(data)
	}
	for _, b := range data {
		if t.scalar[b]&Stop != 0 {
			return true
		}
	}
	return false
}
