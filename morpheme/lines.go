package morpheme

// Store the view coordinates of complete paired separators. Observe the
// input event once, outside any replay of delayed quote or fence tokens.
// Layout is optional evidence. A longer document still goes through the
// ordinary reducers and cannot supply a prefix to a short record.
type lineLayout struct {
	starts           [8]uint32
	head             [MaxVerifySpanBytes]byte
	headLen          uint8
	cr               uint32
	count            uint8
	pending, invalid bool
}

func (ln *laneState) recordLayout(r rune, at uint32) {
	l := &ln.lines
	if l.invalid {
		return
	}
	if r == '\r' && !l.pending {
		l.pending, l.cr = true, at
		return
	}
	if r != '\n' || !l.pending || at != l.cr+1 || int(l.count) == len(l.starts) {
		l.invalid = true
		return
	}
	// Capture the exact opening symbol while the first line owns its
	// slot. Later lines can evict it from the bounded symbol table.
	if l.count == 0 && ln.retainedAtomN != 0 {
		a := ln.retainedAtoms[0]
		if a.FieldID == 0 && a.ViewStart == 0 && a.ViewEnd <= l.cr {
			l.head, l.headLen = ln.targetName(a)
		}
	}
	l.pending = false
	l.starts[l.count] = at + 1
	l.count++
}

// LineRecord borrows a whole single-field view until the next Reset.
// Blank lines are significant. Neither trailing layout nor a second field
// can be mistaken for a missing part of the preceding line.
type LineRecord struct {
	lines      [9][]Atom
	layout     *lineLayout
	strings    []SymbolicString
	count      int
	terminated bool
}

// OpeningIs compares the verified leading name of the first line.
func (r *LineRecord) OpeningIs(name string) bool {
	return r.layout != nil && r.layout.headLen != 0 && string(r.layout.head[:r.layout.headLen]) == name
}

func (r *LineRecord) Len() int         { return r.count }
func (r *LineRecord) Terminated() bool { return r.terminated }
func (r *LineRecord) Line(i int) []Atom {
	if i < 0 || i >= r.count {
		return nil
	}
	return r.lines[i]
}
func (r *LineRecord) Strings() []SymbolicString { return r.strings }

// CompleteLineRecord accepts only intact lines with paired CR/LF and
// exactly one space between separate terms. A blank line has no atoms.
// A gap hidden in a comment, a split literal, an exotic separator or a
// speculative transformation invalidates the complete layout.
func (w *Workspace) CompleteLineRecord() (LineRecord, bool) {
	var r LineRecord
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 ||
		w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return r, false
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		if !w.DeclaredTransportOnly() {
			return r, false
		}
		ln = &w.lanes[1]
	}
	b := &ln.lines
	n := ln.totalAtoms
	if b.count == 0 || b.pending || b.invalid || n == 0 || n != uint32(ln.retainedAtomN) || n > uint32(ln.retainedBoundN) || int(ln.strings.count) > len(ln.strings.words) || ln.fences.seen {
		return r, false
	}
	r.layout = b
	r.strings = ln.strings.words[:ln.strings.count]
	r.terminated = b.starts[b.count-1] == ln.lexer.viewPos
	r.count = int(b.count)
	if !r.terminated {
		r.count++
	}
	atoms := ln.retainedAtoms[:n]
	i := 0
	for j := 0; j < r.count; j++ {
		start, end := uint32(0), ln.lexer.viewPos
		if j > 0 {
			start = b.starts[j-1]
		}
		if j < int(b.count) {
			end = b.starts[j] - 2
		}
		if end < start {
			return LineRecord{}, false
		}
		begin, at := i, start
		for i < len(atoms) && atoms[i].ViewStart < end {
			t := &atoms[i]
			g := &ln.retainedBounds[i]
			const damaged = BoundControlChar | BoundUnicodeSeparator | BoundHTTPField | BoundDocRegion | BoundTruncation | BoundUnparseable
			if t.FieldID != 0 || t.Flags&(AtomFlagComplete|AtomFlagNonASCII) != AtomFlagComplete ||
				t.Transform & ^(TransformURLPercent|TransformFormPlus|TransformJSONEscape) != 0 || g.KindMask&damaged != 0 ||
				t.ViewEnd > end || t.ViewStart < at || t.ViewStart >= t.ViewEnd {
				return LineRecord{}, false
			}
			if t.ViewStart != at && (i == begin || t.ViewStart != at+1 || g.KindMask&BoundWhitespace == 0) {
				return LineRecord{}, false
			}
			at = t.ViewEnd
			i++
		}
		if at != end {
			return LineRecord{}, false
		}
		r.lines[j] = atoms[begin:i:i]
	}
	if i != len(atoms) {
		return LineRecord{}, false
	}
	return r, true
}

// SameIdentifier requires verified byte equality. No hidden prefix,
// hash-only match or symbol from a different field can supply the name.
func (w *Workspace) SameIdentifier(a, b Atom) bool {
	if a.FieldID != b.FieldID {
		return false
	}
	x, m := w.identifierName(a)
	y, n := w.identifierName(b)
	return m != 0 && m == n && x == y
}
