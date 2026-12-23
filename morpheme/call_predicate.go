package morpheme

// CallPredicate links a logical operator to a comparison on a nested
// application. Leaf is a closed nullary call or a projected symbol
// bound to Source. Modifier is optional on a row. Each enclosing call takes
// the previous result as its first argument and only scalar parameters
// thereafter. No symbol lookup or execution is implied.
type CallPredicate struct {
	RawStart, RawEnd                            uint32
	View                                        ViewKind
	Outer, Leaf, Source, Modifier               Atom
	Comparison                                  OperatorCode
	Depth, Parameters                           uint8
	NamedInput, Projection, Escaped, Terminated bool
	Row                                         bool
}

// EffectiveCallPredicate refines an existing predicate island using its
// own retained operands. Require a complete field and a single view.
// The loop descends through calls, then consumes the closing edges in
// reverse nesting order. No source bytes, recursion or new stack.
func (w *Workspace) EffectiveCallPredicate() (CallPredicate, bool) {
	a, gaps, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 9 {
		return CallPredicate{}, false
	}
	var c CallPredicate
	i := 0
	if a[0].IsIdentifierLike() && a[1].Op == OpEq {
		c.NamedInput = true
		i = 2
	}
	if !scalarNumber(&a[i]) {
		return CallPredicate{}, false
	}
	i++
	if a[i].Kind == AtomQuote || a[i].Kind == AtomBracketClose {
		c.Escaped = true
		i++
	}
	if !a[i].IsIdentifierLike() || a[i].Op != OpAnd && a[i].Op != OpOr && a[i].Op != OpXor {
		return CallPredicate{}, false
	}
	for _, g := range w.EffectiveIslands() {
		b, h := g.Binding, g.Head
		if h.Kind != CompPredicateFragment || h.FieldID != 0 || h.Op != a[i].Op || h.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete ||
			b.EdgeAfterPhrase || b.QualifiedEdge || b.OperatorStart != a[i].RawStart || b.OperatorEnd != a[i].RawEnd ||
			b.OperandStart != a[i+1].RawStart || b.OperandEnd != h.RawEnd || c.Escaped != (h.Flags&CompFlagLeftExternalOpen != 0) {
			continue
		}
		if c.Escaped && (b.Edge != a[i-1].Kind || b.EdgeStart != a[i-1].RawStart) {
			continue
		}
		end := len(a)
		for end > i+1 && a[end-1].RawStart >= h.RawEnd {
			end--
		}
		if end <= i+1 || a[end-1].RawEnd != h.RawEnd || end < len(a) && (!b.Terminated || a[end].Kind != AtomCommentBoundary) {
			continue
		}
		valid := true
		for j, t := range a[:end] {
			if gaps[j].BlocksReduction() || t.FieldID != h.FieldID || t.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		c.RawStart, c.RawEnd, c.View, c.Terminated = a[0].RawStart, h.RawEnd, g.View, b.Terminated
		if c.comparison(a[i+1 : end]) {
			return c, true
		}
		break
	}
	return CallPredicate{}, false
}

func scalarNumber(a *Atom) bool {
	return a.IsNumeric() && a.Kind != AtomNumberSequence && a.Kind != AtomNonCanonicalNumber
}

func boundName(a Atom) bool {
	return a.IsIdentifierLike() && a.Op == OpNone && a.Roles&RoleKeyword == 0
}

func (c *CallPredicate) comparison(a []Atom) bool {
	if len(a) < 7 {
		return false
	}
	c.Outer = a[0]
	i := 0
	for i+2 < len(a) && a[i].IsIdentifierLike() && a[i].Op == OpNone && a[i+1].Roles&RoleParenOpen != 0 {
		if c.Depth >= MaxExprStackDepth {
			return false
		}
		c.Leaf = a[i]
		c.Depth++
		i += 2
		if a[i].Roles&RoleParenClose != 0 {
			break
		}
		if a[i].Roles&RoleParenOpen != 0 && i+1 < len(a) && a[i+1].Roles&RoleProjection != 0 {
			if c.Projection || i+4 >= len(a) {
				return false
			}
			c.Projection = true
			i += 2
			// A row projection has no innermost call. Its closing
			// edge belongs to the projection itself, not its consumer.
			if a[i+1].Roles&RoleSourceClause != 0 {
				if !boundName(a[i]) || !boundName(a[i+2]) {
					return false
				}
				c.Row, c.Leaf, c.Source = true, a[i], a[i+2]
				i += 3
				if i+1 < len(a) && a[i].Roles&RoleKeyword != 0 && a[i].Op == OpNone && a[i+1].Kind == AtomInteger && a[i+1].Flags&AtomFlagFiniteExact != 0 {
					c.Modifier = a[i]
					i += 2
				}
				break
			}
			if a[i+2].Roles&RoleParenClose == 0 {
				return false
			}
		}
	}
	remaining := c.Depth
	if !c.Row {
		if c.Depth < 2 || i >= len(a) || a[i].Roles&RoleParenClose == 0 {
			return false
		}
		remaining--
		i++
	}
	if c.Projection {
		if i >= len(a) || a[i].Roles&RoleParenClose == 0 {
			return false
		}
		i++
	}
	for ; remaining > 0; remaining-- {
		for i+1 < len(a) && a[i].Kind == AtomComma && scalarNumber(&a[i+1]) {
			c.Parameters++
			i += 2
		}
		if i >= len(a) || a[i].Roles&RoleParenClose == 0 {
			return false
		}
		i++
	}
	if i+1 >= len(a) || a[i].Op < OpEq || a[i].Op > OpGte || a[i].Roles&RoleCmpOp == 0 {
		return false
	}
	c.Comparison = a[i].Op
	i++
	if c.Escaped && a[i].Kind == AtomQuote {
		i++
	}
	return i+1 == len(a) && (scalarNumber(&a[i]) || a[i].Kind == AtomStringLiteralCandidate)
}
