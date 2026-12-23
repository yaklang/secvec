package morpheme

import "strconv"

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
	list := w.AssignmentRewrites()
	return list.Indexed, list.Indexed.RawEnd != 0
}

// AssignmentList borrows the atoms of a complete field until the next
// workspace reset. Scalar rebindings are observations, not conflicts in
// a collection. The consumer must know whether the name is single-valued.
type AssignmentList struct {
	Indexed IndexRewrite
	atoms   []Atom
	pairs   [MaxRetainedAtoms / 4][2]uint8
	count   int
}

func (s *AssignmentList) ScalarCount() int { return s.count }

// Scalar returns the original key and the two values at the same address.
// Only verified, distinct scalar terms from the same field are returned.
func (s *AssignmentList) Scalar(i int) (key, before, after Atom) {
	pair := s.pairs[:s.count][i]
	a, b := pair[0], pair[1]
	return s.atoms[a], s.atoms[a+2], s.atoms[b+2]
}

// AssignmentValue copies the exact spelling of a verified name or a
// canonical unsigned integer. Missing or rotated symbols fail closed.
func (w *Workspace) AssignmentValue(t Atom) (v [MaxVerifySpanBytes]byte, n uint8) {
	if indexInteger(t) {
		n = uint8(len(strconv.AppendInt(v[:0], t.IntVal, 10)))
		return
	}
	return w.identifierName(t)
}

// AssignmentRewrites validates the entire record before publishing
// any pair. No prefix of a malformed record can supply a binding.
func (w *Workspace) AssignmentRewrites() AssignmentList {
	a, b, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 7 || w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return AssignmentList{}
	}
	var list AssignmentList
	if !w.readAssignments(a, b, &list) {
		return AssignmentList{}
	}
	list.atoms = a
	return list
}

func indexInteger(t Atom) bool {
	const mask = AtomFlagSignedPos | AtomFlagSignedNeg | AtomFlagLeadingZero | AtomFlagNumericOverflow | AtomFlagFiniteExact
	return t.Kind == AtomInteger && t.Flags&mask == AtomFlagFiniteExact && t.IntVal >= 0
}

func (w *Workspace) readAssignments(a []Atom, b []BoundaryEvidence, list *AssignmentList) bool {
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundCommentCandidate
	var at uint32
	for i := range a {
		t := &a[i]
		if t.FieldID != 0 || t.ViewStart != at || t.Flags&(AtomFlagComplete|AtomFlagNonASCII|AtomFlagContainsEscape) != AtomFlagComplete ||
			b[i].BlocksReduction() || b[i].KindMask&damaged != 0 {
			return false
		}
		at = t.ViewEnd
	}
	var order IndexOrder
	for i := 0; i < len(a); {
		key := i
		if _, n := w.identifierName(a[key]); n == 0 {
			return false
		}
		kind := IndexScalar
		i++
		if i >= len(a) {
			return false
		}
		var index uint32
		if a[i].Roles&RoleSquareOpen != 0 {
			kind = IndexAppend
			i++
			if i >= len(a) {
				return false
			}
			if a[i].Roles&RoleSquareClose == 0 {
				kind = IndexExplicit
				if indexInteger(a[i]) && a[i].IntVal < 1<<31 {
					index = uint32(a[i].IntVal)
				} else if _, n := w.identifierName(a[i]); n != 0 {
					kind = IndexMember
					index = uint32(a[i].SymSlot)
				} else {
					return false
				}
				i++
				if i >= len(a) || a[i].Roles&RoleSquareClose == 0 {
					return false
				}
			}
			i++
		}
		if i+1 >= len(a) || a[i].Op != OpEq || a[i].ViewEnd-a[i].ViewStart != 1 {
			return false
		}
		i++
		value := a[i]
		if !indexInteger(value) {
			if _, n := w.identifierName(value); n == 0 {
				return false
			}
		}
		prev, valid := order.Record(a[key].SymSlot, kind, index, key)
		if !valid {
			return false
		}
		if kind == IndexScalar {
			first, _ := order.FirstScalar(a[key].SymSlot)
			if first != key && w.SameIdentifier(a[first], a[key]) && !w.sameAssignmentValue(a[first+2], value) {
				list.pairs[list.count] = [2]uint8{uint8(first), uint8(key)}
				list.count++
			}
		} else if prev >= 0 && list.Indexed.RawEnd == 0 {
			// The empty subscript occupies one fewer atom.
			oldIndex := prev + 4
			if a[prev+2].Roles&RoleSquareClose == 0 {
				oldIndex++
			}
			old := a[oldIndex]
			if !w.sameAssignmentValue(old, value) && w.SameIdentifier(a[prev], a[key]) {
				list.Indexed = IndexRewrite{RawStart: a[prev].RawStart, ReplacementStart: a[key].RawStart, RawEnd: value.RawEnd, Slot: index, Member: kind == IndexMember, MixedOwner: order.scalar[a[key].SymSlot], View: value.View}
			}
		}
		i++
		if i == len(a) {
			break
		}
		if a[i].Op != OpBitAnd || a[i].ViewEnd-a[i].ViewStart != 1 || i+1 == len(a) {
			return false
		}
		i++
	}
	// Once a scalar becomes a collection its receiver can discard
	// earlier values. Do not expose those as stable scalar bindings.
	n := 0
	for _, pair := range list.pairs[:list.count] {
		if !order.collection[a[pair[0]].SymSlot] {
			list.pairs[n] = pair
			n++
		}
	}
	list.count = n
	return true
}

func (w *Workspace) sameAssignmentValue(a, b Atom) bool {
	return a.Kind == AtomInteger && b.Kind == AtomInteger && a.IntVal == b.IntVal || w.SameIdentifier(a, b)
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
	first              [MaxSymbolSlots + 1]int
	scalar, collection [MaxSymbolSlots + 1]bool
	writes             [MaxRetainedAtoms / 5]struct {
		slot   uint32
		owner  uint8
		member bool
		item   int
	}
	count int
}

// FirstScalar identifies the first scalar write. A collection at the
// same name invalidates the scalar interpretation for this record.
func (s *IndexOrder) FirstScalar(owner uint8) (int, bool) {
	if owner == 0 || owner > MaxSymbolSlots || !s.scalar[owner] || s.collection[owner] {
		return 0, false
	}
	return s.first[owner], true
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
		if !s.scalar[owner] {
			s.first[owner] = item
			s.scalar[owner] = true
		}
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
