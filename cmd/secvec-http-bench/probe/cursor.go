//go:build secvec_observe

package probe

// Cursor tracks the committed raw prefix of one lane. A native handoff
// may commit no bytes; the following Go action can still take that byte.
// Logical commitments do not count speculative reads or vector loads.
type Cursor struct {
	pos, limit, native int
	live               bool
}

func RawLane(n, initial int) Cursor {
	if !active {
		return Cursor{}
	}
	RawStart(n, initial)
	return Cursor{initial, n, initial, true}
}

func (c *Cursor) advance(from, to int) {
	if c.pos != from || to < from || to > c.limit {
		panic("probe: discontinuous raw commits")
	}
	c.pos = to
}

func (c *Cursor) Native(from, to int) {
	if !c.live {
		return
	}
	c.advance(from, to)
	NativeAdvance(from, to, c.limit)
	c.native += to - from
}

func (c *Cursor) Go(from, to int) {
	if c.live {
		c.advance(from, to)
	}
}

func (c *Cursor) Finish() {
	if !c.live {
		return
	}
	if c.pos != c.limit {
		panic("probe: incomplete raw accounting")
	}
	Add("raw.go_committed", c.pos-c.native)
	Add("raw.native_committed", c.native)
	Committed("raw.go", c.pos-c.native)
	Committed("raw.native", c.native)
	c.live = false
}

// Extent is a completed logical prefix. Record only the bytes actually
// consumed. Different clipping limits stay distinct. A zero-width call
// may be a valid no-progress event and is not a repeated span.
func Extent(op string, b []byte, selector any, n int) {
	visitExtent(op, b, selector, n, n)
	Prefix(op, b, n)
}

// CommittedExtent preserves the cursor/selector history without assuming
// that a reducer read every byte represented by its shared tokens.
func CommittedExtent(op string, b []byte, selector any, n int) {
	visitExtent(op, b, selector, n, 0)
	Committed(op, n)
}

func visitExtent(op string, b []byte, selector any, n, searched int) {
	if !active {
		return
	}
	if n < 0 || n > len(b) {
		panic("probe: invalid visit extent")
	}
	if n == 0 {
		Add(op+".no_progress", 0)
		return
	}
	visit(op, "", b, struct {
		Selection any
		End       int
	}{selector, n}, searched)
}
