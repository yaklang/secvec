package morpheme

import "encoding/base64"

// TextTransform describes a tentative spelling, never a declared
// transport. A complete field can have at most one such hypothesis.
type TextTransform uint8

const (
	Base64ThenROT13 TextTransform = iota + 1
	ROT13ThenBase64
)

// Bound the additional work to one short, printable scalar. No prefix
// can be returned when the field exceeds the supported token size.
const MaxTransferToken = 344

type textCandidate struct {
	data    [MaxTransferToken / 4 * 3]byte
	n       uint16
	invalid bool
}
type textTransfer struct {
	q              [4]byte
	n              uint16
	pad, invalid   bool
	plain, rotated textCandidate
}

// ObserveTextTransfer opts in for the next complete field, immediately
// after Reset. Recognition consumes input events before quote replay.
// It cannot change the atoms, reducers or vectors of either lane.
func (w *Workspace) ObserveTextTransfer() {
	if w.rawPos == 0 && !w.finished && w.curFieldID == 0 {
		if w.cfg.Budget.MaxDerivedViews == 0 {
			w.Status |= StatusOverflowViews | StatusPartial
			return
		}
		if k := w.cfg.Budget.MaxParallelCandidates; k != 0 && k < 2 {
			w.Status |= StatusOverflowCandidates | StatusPartial
			return
		}
		w.transfer = true
		w.lanes[0].text = textTransfer{}
	}
}

// TextTransfer exposes a borrowed hypothesis only after Finish. The
// caller must validate an independent complete structure. The result
// cannot be combined with symbols from the source or other fields.
func (w *Workspace) TextTransfer() ([]byte, TextTransform) {
	if !w.transfer || !w.finished || w.curFieldID > 1 || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 {
		return nil, 0
	}
	t := &w.lanes[0].text
	if w.DerivedChanged() {
		if !w.cfg.DeclaredOnly {
			return nil, 0
		}
		t = &w.lanes[1].text
	}
	if t.invalid || t.n < 8 || t.n%4 != 0 || t.plain.invalid == t.rotated.invalid {
		return nil, 0
	}
	if !t.plain.invalid {
		return t.plain.data[:t.plain.n], Base64ThenROT13
	}
	return t.rotated.data[:t.rotated.n], ROT13ThenBase64
}

func rotateASCII(b byte) byte {
	switch {
	case b >= 'A' && b <= 'M' || b >= 'a' && b <= 'm':
		return b + 13
	case b >= 'N' && b <= 'Z' || b >= 'n' && b <= 'z':
		return b - 13
	}
	return b
}

var strictTransfer = base64.StdEncoding.Strict()

func (c *textCandidate) quantum(q [4]byte, rotateOutput bool) {
	if c.invalid {
		return
	}
	dst := c.data[c.n : c.n+3]
	n, err := strictTransfer.Decode(dst, q[:])
	if err != nil {
		c.invalid = true
		return
	}
	for i, b := range dst[:n] {
		if b < ' ' || b > '~' {
			c.invalid = true
			return
		}
		if rotateOutput {
			dst[i] = rotateASCII(b)
		}
	}
	c.n += uint16(n)
}

func (t *textTransfer) feed(ev runeEvent) {
	if t.invalid {
		return
	}
	if !ev.validUTF8 || ev.r < '!' || ev.r > '~' || ev.transform & ^(TransformURLPercent|TransformJSONEscape) != 0 ||
		t.n == MaxTransferToken || t.pad && ev.r != '=' {
		t.invalid = true
		return
	}
	t.pad = ev.r == '='
	t.q[t.n%4] = byte(ev.r)
	t.n++
	if t.n%4 != 0 {
		return
	}
	t.plain.quantum(t.q, true)
	q := t.q
	for i, b := range q {
		q[i] = rotateASCII(b)
	}
	t.rotated.quantum(q, false)
	t.invalid = t.plain.invalid && t.rotated.invalid
}

func (w *Workspace) feedInput(l *laneLexer, ev runeEvent) {
	if w.transfer {
		if l.fieldID != 0 {
			w.transfer = false
		} else {
			t := &w.lanes[w.laneIndex(l.view)].text
			t.feed(ev)
			if k := w.cfg.Budget.MaxDecodeBytes; k != 0 && uint32(max(t.plain.n, t.rotated.n)) > k {
				w.transfer = false
				w.Status |= StatusOverflowViews | StatusPartial
			}
		}
	}
	if ev.r < ' ' {
		w.lanes[w.laneIndex(l.view)].lines.boundary(ev.r, l.viewPos)
	}
	w.feedLaneRune(l, ev)
}
