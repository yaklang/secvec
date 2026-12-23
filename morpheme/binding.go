package morpheme

// A bound operand belongs to this exact operator, including when the
// expression has outlived the retained prefix of atom and relation records.
func (op *exprStackNode) binding(rhs exprStackNode) Binding {
	return Binding{Edge: op.edge.kind, EdgeStart: op.edge.start, Numeric: rhs.numericRelation,
		OperandStart: rhs.rawStart, OperandEnd: rhs.rawEnd, OperandTruth: rhs.val.Truth}
}

// recentAtomCount includes the currently reduced expression, bounded by
// the ring. It is an observation count, never proof of completeness.
func (ln *laneState) recentAtomCount(start, end uint32) uint16 {
	n := uint16(0)
	for i := 1; i <= int(ln.ringCount); i++ {
		a := &ln.atomRing[(int(ln.ringHead)+AtomRingSize-i)%AtomRingSize]
		if a.RawStart < start {
			break
		}
		if a.RawEnd <= end {
			n++
		}
	}
	return n
}

// Keep a dense clause prefix when a number changes directly into a
// keyword, the next keyword is distinct from a logical/comparison operator,
// and an operand follows. Numeric units and an isolated keyword cannot
// establish a clause. Interpretation belongs to the caller.
func (w *Workspace) reduceAdjacentClause(idx int, a Atom) {
	ln := &w.lanes[idx]
	if ln.ringCount < 4 || a.Kind == AtomKeywordCandidate || a.Flags&AtomFlagComplete == 0 {
		return
	}
	i := (int(ln.ringHead) + AtomRingSize - 4) % AtomRingSize
	n := &ln.atomRing[i]
	if !n.IsNumeric() || n.Kind == AtomNumberSequence || n.Flags&AtomFlagComplete == 0 || n.FieldID != a.FieldID {
		return
	}
	j := (i + 1) % AtomRingSize
	k := (j + 1) % AtomRingSize
	left, right := &ln.atomRing[j], &ln.atomRing[k]
	if left.Kind != AtomKeywordCandidate || right.Kind != AtomKeywordCandidate || left.Op != OpNone || right.Op != OpNone ||
		ln.boundRing[j].KindMask&BoundNumIdent == 0 || left.RawEnd >= right.RawStart || right.RawEnd >= a.RawStart {
		return
	}
	if ln.boundRing[k].BlocksReduction() || ln.boundRing[(k+1)%AtomRingSize].BlocksReduction() {
		return
	}
	flags := CompFlagComplete | CompFlagLeftExternalOpen
	if a.View != ViewRaw {
		flags |= CompFlagFromDecodedView
	}
	if ln.lexer.inFenceRegion {
		flags |= CompFlagInsideDocFence
	}
	w.recordBoundComposite(idx, CompositeAtom{Kind: CompClause, Frag: FragCompleteExpression,
		FieldID: a.FieldID, View: a.View, LeftRole: left.Roles, RightRole: a.Roles, Flags: flags, RawStart: n.RawStart, RawEnd: a.RawEnd},
		Binding{Edge: n.Kind, EdgeStart: n.RawStart, OperandStart: a.RawStart, OperandEnd: a.RawEnd})
}
