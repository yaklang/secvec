package plans

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// Direction binds a start row, a property program and a body selector.
// It is immutable. Each message has its own Head and optional columns.
type Direction struct {
	keys     *ragel.PropertyPlan
	program  *ragel.PropertyProgram
	response bool
	body     *ragel.GrammarPlan
	plain    BodyFacts
	window   int
}

func (p *Direction) CompileColumns(s ...ragel.PropertySelection) (*ragel.PropertyColumnPlan, error) {
	return p.program.CompilePropertyColumns(s...)
}
func (p *Direction) Properties() *ragel.PropertyProgram { return p.program }

type BodyFacts struct{ Known, Facts uint64 }

func (b BodyFacts) Get(id ragel.FactID) (bool, bool) {
	if id == 0 || id > 64 {
		return false, false
	}
	bit := uint64(1) << (id - 1)
	return b.Facts&bit != 0, b.Known&bit != 0
}

func (p *Direction) ProjectBody(c ragel.Class) BodyFacts {
	if c == 0 {
		return p.plain
	}
	return p.evaluateBody(ragel.MediaReference{Classes: c, Present: true})
}
func (p *Direction) evaluateBody(m ragel.MediaReference) BodyFacts {
	out := p.body.Project(Body, ragel.ViewFacts{}, m)
	return BodyFacts{out.Known, out.Facts}
}

type Framing uint8

const (
	Undecided Framing = iota
	NoEntity
	Fixed
	ChunkFrames
	CloseDelimited
	Ambiguous
)

type Control struct {
	ragel.PropertyFacts
	ContainsChunked, Chunked, Identity bool
}

type Head struct {
	plan                                             *Direction
	columns                                          *ragel.PropertyColumns
	limit                                            int
	Start, Next, Code                                int
	Lengths, Transfers, Declared                     int
	Framing                                          Framing
	Media                                            ragel.MediaReference
	Body                                             BodyFacts
	Status                                           ragel.GrammarStatus
	CRLF, BareLF, ContainsChunked, Chunked, Identity bool
	ambiguous                                        bool
}

func (h *Head) SplitStart(p *Direction, data []byte, out *StartLine) ([]byte, []byte) {
	return h.SplitStartPath(p, data, out, nil, nil)
}
func (h *Head) SplitStartPath(p *Direction, data []byte, out *StartLine, plan *ragel.PathPlan, path *ragel.PathBatch) ([]byte, []byte) {
	if path != nil {
		if plan == nil || p.response {
			*path = ragel.PathBatch{}
			path = nil
		} else {
			_ = path.Reset(plan)
		}
	}
	line, rest := Start().split(data, p.response, out, path)
	*h = Head{plan: p, limit: len(data), Start: out.Start, Next: out.Next, Code: out.Code, Declared: -1, Status: out.Status}
	if out.Terminated {
		h.ending(out.End)
	}
	return line, rest
}

func (h *Head) UseColumns(c *ragel.PropertyColumns) error {
	if h.plan == nil || h.columns != nil {
		return errors.New("plans: property subscription out of order")
	}
	if err := c.Bind(h.plan.program); err != nil {
		return err
	}
	h.columns = c
	return nil
}

func (h *Head) SplitHeader(data, scratch []byte, hash bool, f *ragel.PropertyLine, c *Control) ([]byte, []byte, []byte) {
	return h.OpenHeader(data, scratch, hash, f, c, nil)
}

func (h *Head) OpenHeader(data, scratch []byte, hash bool, f *ragel.PropertyLine, c *Control, list *ragel.ListCursor) (line, rest, lower []byte) {
	*c = Control{}
	base := h.limit - len(data)
	line, rest, lower = h.plan.program.Open(data, scratch, hash, base, h.limit, f, &c.PropertyFacts, list, h.columns)
	if list == nil || !list.Active() {
		h.commit(base, len(line), h.limit-len(rest), rest != nil, f, c)
	}
	return
}

// CloseCookie consumes the list's committed boundary. Length, value and
// line ending are outputs of that cursor, including after an early stop.
func (h *Head) CloseCookie(data []byte, f *ragel.PropertyLine, c *ragel.ListCursor) (line, rest []byte) {
	if f == nil || c == nil || !c.Active() {
		return nil, nil
	}
	from := f.Delimiter + 1
	if from <= 0 || from > len(data) {
		return nil, nil
	}
	lo, hi, end, next, nul, terminated, ok := c.Release(data[from:])
	if !ok {
		return nil, nil
	}
	f.HasNUL = f.HasNUL || nul
	f.ValueStart, f.ValueEnd = from+lo, from+hi
	line = data[:from+end]
	if terminated {
		rest = data[from+next:]
	}
	h.commit(h.limit-len(data), len(line), h.limit-len(rest), terminated, f, &Control{})
	return
}

func (h *Head) ending(end int) {
	if h.Next-h.Start > h.plan.window {
		return
	}
	if h.Next-end >= 2 {
		h.CRLF = true
	} else {
		h.BareLF = true
	}
	if h.CRLF && h.BareLF {
		h.Status |= ragel.Invalid | ragel.Recovered
	}
}

func (h *Head) MixedContinuation(rest []byte) bool {
	if h.plan == nil {
		return false
	}
	available := h.plan.window - (h.Next - h.Start)
	if available < 0 {
		return h.BareLF && h.CRLF
	}
	return h.BareLF || h.plan.keys.BareTerminator(rest[:min(len(rest), available)])
}

// commit combines only already reduced facts. A malformed occurrence is
// retained and cannot validate an otherwise ambiguous body choice.
func (h *Head) commit(base, width, next int, terminated bool, f *ragel.PropertyLine, c *Control) {
	h.Next = next
	if !terminated {
		h.Status |= ragel.Partial
	}
	if width == 0 {
		if terminated {
			h.seal()
		}
		return
	}
	if terminated {
		h.ending(base + width)
	}
	invalid := !f.Valid || f.HasNUL
	if invalid {
		h.Status |= ragel.Invalid | ragel.Recovered
	}
	switch f.Role {
	case HeaderContentLength:
		h.Lengths++
		h.Declared = c.Length
		if c.InvalidLength {
			h.Declared = -1
		}
		h.ambiguous = h.ambiguous || invalid || c.Status != 0 || h.Lengths > 1 || h.Transfers != 0
	case HeaderTransferEncoding:
		n := f.ValueEnd - f.ValueStart
		c.ContainsChunked = c.Lo&1 != 0
		c.Chunked = n == len("chunked") && c.ContainsChunked
		c.Identity = n == len("identity") && c.Lo&2 != 0
		if n == 0 {
			c.Status |= ragel.Invalid | ragel.Recovered
		}
		h.Transfers++
		h.ContainsChunked = h.ContainsChunked || c.ContainsChunked
		h.Chunked, h.Identity = c.Chunked, c.Identity
		h.ambiguous = h.ambiguous || invalid || !c.Chunked || h.Transfers > 1 || h.Lengths != 0
	case HeaderContentType:
		h.Media.Add(&c.Media, base)
		if invalid {
			h.Media.Status |= ragel.Invalid | ragel.Recovered
			h.Media.Classes = 0
		}
		h.Status |= h.Media.Status
	}
	h.Status |= c.Status
}

func (h *Head) seal() {
	switch {
	case h.plan.response && (h.Code/100 == 1 || h.Code == 204 || h.Code == 304):
		h.Framing = NoEntity
	case h.ambiguous:
		h.Framing = Ambiguous
		h.Status |= ragel.Invalid | ragel.Recovered
	case h.Chunked:
		h.Framing = ChunkFrames
	case h.Declared >= 0:
		h.Framing = Fixed
	case h.plan.response:
		h.Framing = CloseDelimited
	default:
		h.Framing = NoEntity
	}
	if h.Media.Status != 0 {
		h.Body = h.plan.evaluateBody(h.Media)
	} else {
		h.Body = h.plan.ProjectBody(h.Media.Classes)
	}
}
