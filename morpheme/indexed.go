package morpheme

// IndexRewrite is a pair of writes under zero-based append semantics.
// The first writes an address, possibly by append. The second
// names that address with a distinct scalar value. The byte range includes
// both writes, and belongs to one complete assignment list.
type IndexRewrite struct {
	RawStart, ReplacementStart, RawEnd uint32
	Slot                               uint32 // numeric position or verified member symbol ID
	Member, MixedOwner                 bool
	View                               ViewKind
}

// IndexedRewrite consumes only the retained typed values. In particular
// a repeated key, a pair of appends or a hash match alone cannot supply
// a rewrite. Do not export a proof before checking the entire record.
func (w *Workspace) IndexedRewrite() (IndexRewrite, bool) {
	a, b, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 12 || w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return IndexRewrite{}, false
	}
	return w.indexedRewrite(a, b)
}

func indexInteger(t Atom) bool {
	const mask = AtomFlagSignedPos | AtomFlagSignedNeg | AtomFlagLeadingZero | AtomFlagNumericOverflow | AtomFlagFiniteExact
	return t.Kind == AtomInteger && t.Flags&mask == AtomFlagFiniteExact && t.IntVal >= 0
}

func (w *Workspace) indexedRewrite(a []Atom, b []BoundaryEvidence) (out IndexRewrite, ok bool) {
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundCommentCandidate
	var at uint32
	for i := range a {
		t := &a[i]
		if t.FieldID != 0 || t.ViewStart != at || t.Flags&(AtomFlagComplete|AtomFlagNonASCII|AtomFlagContainsEscape) != AtomFlagComplete ||
			b[i].BlocksReduction() || b[i].KindMask&damaged != 0 {
			return IndexRewrite{}, false
		}
		at = t.ViewEnd
	}
	var order IndexOrder
	for i := 0; i < len(a); {
		key := i
		if _, n := w.identifierName(a[key]); n == 0 {
			return IndexRewrite{}, false
		}
		kind := IndexScalar
		i++
		if i >= len(a) {
			return IndexRewrite{}, false
		}
		var index uint32
		if a[i].Roles&RoleSquareOpen != 0 {
			kind = IndexAppend
			i++
			if i >= len(a) {
				return IndexRewrite{}, false
			}
			if a[i].Roles&RoleSquareClose == 0 {
				kind = IndexExplicit
				if indexInteger(a[i]) && a[i].IntVal < 1<<31 {
					index = uint32(a[i].IntVal)
				} else if _, n := w.identifierName(a[i]); n != 0 {
					kind = IndexMember
					index = uint32(a[i].SymSlot)
				} else {
					return IndexRewrite{}, false
				}
				i++
				if i >= len(a) || a[i].Roles&RoleSquareClose == 0 {
					return IndexRewrite{}, false
				}
			}
			i++
		}
		if i+1 >= len(a) || a[i].Op != OpEq || a[i].ViewEnd-a[i].ViewStart != 1 {
			return IndexRewrite{}, false
		}
		i++
		value := a[i]
		if !indexInteger(value) {
			if _, n := w.identifierName(value); n == 0 {
				return IndexRewrite{}, false
			}
		}
		prev, valid := order.Record(a[key].SymSlot, kind, index, key)
		if !valid {
			return IndexRewrite{}, false
		}
		if prev >= 0 && out.RawEnd == 0 {
			// The empty subscript occupies one fewer atom.
			oldIndex := prev + 4
			if a[prev+2].Roles&RoleSquareClose == 0 {
				oldIndex++
			}
			old := a[oldIndex]
			same := old.Kind == AtomInteger && value.Kind == AtomInteger && old.IntVal == value.IntVal || w.SameIdentifier(old, value)
			if !same && w.SameIdentifier(a[prev], a[key]) {
				out = IndexRewrite{RawStart: a[prev].RawStart, ReplacementStart: a[key].RawStart, RawEnd: value.RawEnd, Slot: index, Member: kind == IndexMember, MixedOwner: order.scalar[a[key].SymSlot], View: value.View}
			}
		}
		i++
		if i == len(a) {
			break
		}
		if a[i].Op != OpBitAnd || a[i].ViewEnd-a[i].ViewStart != 1 || i+1 == len(a) {
			return IndexRewrite{}, false
		}
		i++
	}
	return out, out.RawEnd != 0
}

// IndexKind distinguishes a scalar binding, an implicit append, and
// an explicit numeric or symbolic address.
type IndexKind uint8

const (
	IndexScalar IndexKind = iota
	IndexAppend
	IndexExplicit
	IndexMember
)

// IndexOrder resolves addresses only. The caller supplies exact local
// symbol IDs and compares values independently. Never reuse an order
// across records. No values or field slices are retained.
type IndexOrder struct {
	next               [MaxSymbolSlots + 1]uint32
	scalar, collection [MaxSymbolSlots + 1]bool
	writes             [MaxRetainedAtoms / 5]struct {
		slot   uint32
		owner  uint8
		member bool
		item   int
	}
	count int
}

// Record returns the first indexed write to the same address, or -1
// when none exists. Scalar values never occupy an indexed address.
// A scalar after indexed writes can reset the collection, invalidating
// all earlier addresses. A false second result revokes the entire proof.
func (s *IndexOrder) Record(owner uint8, kind IndexKind, slot uint32, item int) (int, bool) {
	if owner == 0 || owner > MaxSymbolSlots || item < 0 || kind > IndexMember || slot >= 1<<31 {
		return -1, false
	}
	if kind == IndexScalar {
		s.scalar[owner] = true
		return -1, !s.collection[owner]
	}
	s.collection[owner] = true
	member := kind == IndexMember
	if member {
		if slot == 0 || slot > MaxSymbolSlots {
			return -1, false
		}
	} else {
		if kind == IndexAppend {
			slot = s.next[owner]
			if slot >= 1<<31 {
				return -1, false
			}
		}
		s.next[owner] = max(s.next[owner], slot+1)
	}
	for i := 0; i < s.count; i++ {
		a := &s.writes[i]
		if a.owner == owner && a.member == member && a.slot == slot {
			return a.item, true
		}
	}
	if s.count >= len(s.writes) {
		return -1, false
	}
	a := &s.writes[s.count]
	a.item, a.owner, a.member, a.slot = item, owner, member, slot
	s.count++
	return -1, true
}
