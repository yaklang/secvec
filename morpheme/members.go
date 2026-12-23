package morpheme

// MemberTable compares canonical scalar bindings within one record.
// Scope is the identity of the containing object, not a nesting depth.
// Callers supply the decoded name, scalar kind and canonical spelling.
// The table owns its verified bytes and retains neither a wire slice nor
// an unresolved prefix. Reset it for each independent document.
type MemberTable struct {
	entries [MaxSymbolSlots]struct {
		scope            int
		key, value, form [MaxVerifySpanBytes]byte
		kind             AtomKind
		n, m, f          uint8
		decoded          bool
	}
	count int
}

// Bind compares against the first value in the same scope. The second
// return value records whether either identity involved decoding.
// Missing evidence and a full table cannot establish inequality.
func (s *MemberTable) Bind(scope int, key []byte, kind AtomKind, value []byte, decoded bool) (ValueRelation, bool) {
	r := s.Compare(scope, key, nil, kind, value, decoded)
	return r.Relation, r.Decoded
}

// MemberComparison distinguishes exact key identity from an optional
// cross-script visual conflict. The latter cannot establish inequality
// at one address, so Relation stays unknown.
type MemberComparison struct {
	Relation                ValueRelation
	Decoded, VisualConflict bool
}

// Compare accepts the exact spelling, a separate mixed-script
// comparison form, or both. A form can only match an actual ASCII key.
// Two projections never certify a match, even if they look identical.
func (s *MemberTable) Compare(scope int, key, mixed []byte, kind AtomKind, value []byte, decoded bool) MemberComparison {
	result := MemberComparison{Relation: ValRelUnknown}
	if scope < 0 || len(key)+len(mixed) == 0 || len(key) > MaxVerifySpanBytes || len(mixed) > MaxVerifySpanBytes || kind == AtomNone || len(value) > MaxVerifySpanBytes {
		return result
	}
	for i := 0; i < s.count; i++ {
		a := &s.entries[i]
		if a.scope != scope {
			continue
		}
		exact := len(key) != 0 && string(a.key[:a.n]) == string(key)
		visual := a.f != 0 && len(mixed) == 0 && string(a.form[:a.f]) == string(key) ||
			a.f == 0 && len(mixed) != 0 && string(a.key[:a.n]) == string(mixed)
		if !exact && !visual {
			continue
		}
		equal := a.kind == kind && string(a.value[:a.m]) == string(value)
		if exact {
			rel := ValRelNotEqual
			if equal {
				rel = ValRelEqual
			}
			return MemberComparison{Relation: rel, Decoded: a.decoded || decoded}
		}
		if !equal {
			result.VisualConflict, result.Decoded = true, a.decoded || decoded
		}
	}
	if s.count < len(s.entries) {
		a := &s.entries[s.count]
		s.count++
		a.scope, a.kind, a.decoded = scope, kind, decoded
		a.n = uint8(copy(a.key[:], key))
		a.f = uint8(copy(a.form[:], mixed))
		a.m = uint8(copy(a.value[:], value))
	}
	return result
}
