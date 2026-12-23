package morpheme

// MemberTable compares canonical scalar bindings within one record.
// Scope is the identity of the containing object, not a nesting depth.
// Callers supply the decoded name, scalar kind and canonical spelling.
// The table owns its verified bytes and retains neither a wire slice nor
// an unresolved prefix. Reset it for each independent document.
type MemberTable struct {
	entries [MaxSymbolSlots]struct {
		scope      int
		key, value [MaxVerifySpanBytes]byte
		kind       AtomKind
		n, m       uint8
		decoded    bool
	}
	count int
}

// Bind compares against the first value in the same scope. The second
// return value records whether either identity involved decoding.
// Missing evidence and a full table cannot establish inequality.
func (s *MemberTable) Bind(scope int, key []byte, kind AtomKind, value []byte, decoded bool) (ValueRelation, bool) {
	if scope < 0 || len(key) == 0 || len(key) > MaxVerifySpanBytes || kind == AtomNone || len(value) > MaxVerifySpanBytes {
		return ValRelUnknown, false
	}
	for i := 0; i < s.count; i++ {
		a := &s.entries[i]
		if a.scope != scope || int(a.n) != len(key) || string(a.key[:a.n]) != string(key) {
			continue
		}
		if a.kind == kind && string(a.value[:a.m]) == string(value) {
			return ValRelEqual, a.decoded || decoded
		}
		return ValRelNotEqual, a.decoded || decoded
	}
	if s.count < len(s.entries) {
		a := &s.entries[s.count]
		s.count++
		a.scope, a.kind, a.decoded = scope, kind, decoded
		a.n = uint8(copy(a.key[:], key))
		a.m = uint8(copy(a.value[:], value))
	}
	return ValRelUnknown, false
}
