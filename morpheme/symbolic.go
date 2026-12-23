package morpheme

// SymbolicString is an exact single word, or a phrase of plain words,
// observed inside a closed literal. Phrases carry no text. Even an
// unrecognized literal occupies its own slot, so it cannot silently
// disappear from a proof requiring all strings in a field.
type SymbolicString struct {
	RawStart, RawEnd uint32
	Phrase           bool
	name             [MaxVerifySpanBytes]byte
	n                uint8
}

func (s *SymbolicString) IsName() bool        { return s.n > 0 }
func (s *SymbolicString) Is(word string) bool { return s.n != 0 && string(s.name[:s.n]) == word }
func (s *SymbolicString) SameName(t *SymbolicString) bool {
	return s.n != 0 && s.n == t.n && s.name == t.name
}

type stringTable struct {
	words [MaxRetainedAtoms / 2]SymbolicString
	count uint8
}

func (ln *laneState) observeString(a Atom) {
	t := &ln.strings
	if int(t.count) >= len(t.words) {
		t.count = uint8(len(t.words) + 1)
		return
	}
	v := &t.words[t.count]
	t.count++
	*v = SymbolicString{RawStart: a.RawStart, RawEnd: a.RawEnd}
	if a.Flags&(AtomFlagContainsEscape|AtomFlagComplete) != AtomFlagComplete || a.Transform&TransformControl != 0 {
		return
	}
	l := &ln.lexer
	if n := l.quotedNameLen; n > 0 {
		copy(v.name[:], l.inlineBuf[:n])
		v.n = n
		return
	}
	if l.literal.Len() < 2 {
		return
	}
	for i := 0; i < l.literal.Len(); i++ {
		if !l.literal.Word(i) {
			return
		}
	}
	v.Phrase = true
}

// CompleteSymbolicField requires the original, contiguous sequence of
// every atom, boundary and literal. It cannot certify a retained prefix,
// speculative transform, second field, damaged input or trailing comment.
func (w *Workspace) CompleteSymbolicField() ([]Atom, []BoundaryEvidence, []SymbolicString, bool) {
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 {
		return nil, nil, nil, false
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		if !w.cfg.DeclaredOnly {
			return nil, nil, nil, false
		}
		ln = &w.lanes[1]
	}
	n := ln.totalAtoms
	if n == 0 || n != uint32(ln.retainedAtomN) || n > uint32(ln.retainedBoundN) || int(ln.strings.count) > len(ln.strings.words) || ln.retainedAtoms[0].RawStart != 0 || ln.retainedAtoms[n-1].RawEnd != w.rawPos || ln.retainedAtoms[n-1].FieldID != 0 {
		return nil, nil, nil, false
	}
	return ln.retainedAtoms[:n], ln.retainedBounds[:n], ln.strings.words[:ln.strings.count], true
}
