package morpheme

import "unicode/utf8"

// EscapedOperand borrows one reduced value and its exact original
// coordinates. Bytes are only valid until Reset. A second, independent
// grammar must establish what the value means in the enclosing record.
type EscapedOperand struct {
	Bytes            []byte
	RawStart, RawEnd uint32
	Transform        TransformMask
	Nested           bool
}

// The observer follows one transport view, including the shared prefix
// before the first fork. It accepts the first assignment on the opening
// line only. The decoder uses the ordinary, strict percent production.
type operandObserver struct {
	decoder             derivedDecoder
	data                [MaxTransferToken]byte
	start, end          uint32
	n                   uint16
	closed, bad, nested bool
}

// ObserveEscapedOperand enables optional value reduction for this field.
// Call immediately after Reset, before the first chunk.
func (w *Workspace) ObserveEscapedOperand() {
	if !w.cfg.EnableDerivedView || w.finished || w.rawPos != 0 || w.curFieldID != 0 || w.cfg.HypothesisDecode ||
		!w.cfg.DeclaredOnly && w.cfg.Mode != ModePayload {
		return
	}
	if w.cfg.Budget.MaxDerivedViews == 0 {
		w.Status |= StatusOverflowViews | StatusPartial
		return
	}
	if k := w.cfg.Budget.MaxParallelCandidates; k != 0 && k < 2 {
		w.Status |= StatusOverflowCandidates | StatusPartial
		return
	}
	w.observeOperand = true
	w.operand = operandObserver{}
}

func (o *operandObserver) emit(ev runeEvent) {
	if o.bad {
		return
	}
	if !ev.validUTF8 || ev.r < ' ' || ev.r == 0x7f || ev.r == '%' && ev.transform&TransformURLPercent == 0 ||
		ev.transform & ^(TransformURLPercent|TransformFormPlus|TransformUnicodeCompat) != 0 {
		o.bad = true
		return
	}
	o.nested = o.nested || ev.r == '%'
	n := utf8.RuneLen(ev.r)
	if n < 1 || int(o.n)+n > len(o.data) {
		o.bad = true
		return
	}
	o.n += uint16(utf8.EncodeRune(o.data[o.n:], ev.r))
}

func (w *Workspace) collectOperand(l *laneLexer, ev runeEvent) {
	o := &w.operand
	if o.bad || o.closed {
		return
	}
	if w.cfg.DeclaredOnly && w.derivedForked {
		if l.view == ViewRaw {
			return
		}
	} else if l.view != ViewRaw {
		return
	}
	if l.fieldID != 0 || !ev.validUTF8 || ev.r < ' ' || ev.r >= 0x7f ||
		ev.transform & ^(TransformURLPercent|TransformFormPlus|TransformJSONEscape) != 0 {
		o.bad = true
		return
	}
	if o.start == 0 {
		if ev.r == '=' {
			o.start, o.end = ev.rawEnd, ev.rawEnd
			o.decoder.reset(ModeQuery, false, w.cfg.Budget.MaxDecodeBytes)
			o.decoder.declaredOnly = true
		}
		return
	}
	if ev.rawStart != o.end {
		o.bad = true
		return
	}
	if ev.r == ' ' {
		o.closed = true
		if o.decoder.flushEOF(o.emit) || o.decoder.pendingControl != 0 {
			o.bad = true
		}
	} else {
		if ev.r == '&' || ev.r == '#' || ev.r == '?' {
			o.bad = true
			return
		}
		o.end = ev.rawEnd
		// Never carry outer escape flags into the inner grammar.
		ev.transform = 0
		o.decoder.feedRawRune(ev, o.emit)
	}
	if o.decoder.drv.overflowed || w.cfg.Budget.MaxDecodeBytes != 0 && uint32(o.n) > w.cfg.Budget.MaxDecodeBytes {
		w.Status |= StatusOverflowViews | StatusPartial
		o.bad = true
	}
}

// EscapedSection returns only complete, length-reducing operands inside
// a closed initial section. The caller must check both the parameter
// boundary and its owning grammar against the returned line terms.
func (w *Workspace) EscapedSection() (LineRecord, EscapedOperand, bool) {
	o := &w.operand
	if !w.observeOperand || !o.closed || o.bad || o.n == 0 || uint32(o.n) >= o.end-o.start ||
		o.decoder.applied&TransformURLPercent == 0 || w.cfg.DeclaredOnly && w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return LineRecord{}, EscapedOperand{}, false
	}
	r, ok := w.recordWithOperand(true, o)
	if !ok {
		return LineRecord{}, EscapedOperand{}, false
	}
	return r, EscapedOperand{Bytes: o.data[:o.n:o.n], RawStart: o.start, RawEnd: o.end, Transform: o.decoder.applied, Nested: o.nested}, true
}
