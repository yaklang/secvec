package secvec

import "github.com/yaklang/secvec/morpheme"

// Accumulated by httpKeyState while the framer is already visiting
// the name. Subscripts may be empty, canonical decimals or simple names.
type indexSuffix struct {
	slot                  uint32
	width                 uint8
	member                bool
	open, closed, invalid bool
}

func (s *indexSuffix) observe(c byte) {
	switch {
	case s.invalid || s.closed:
		s.invalid = true
	case !s.open:
		s.open = c == '['
	case c == ']':
		s.closed = true
	case s.width == morpheme.MaxVerifySpanBytes:
		s.invalid = true
	case s.member || s.width == 0 && (isASCIIAlpha(c) || c == '_'):
		s.member = true
		s.width++
	case c < '0' || c > '9' || s.width != 0 && s.slot == 0 || s.slot > ((1<<31)-1-uint32(c-'0'))/10:
		s.invalid = true
	default:
		s.slot = s.slot*10 + uint32(c-'0')
		s.width++
	}
}

func (k *httpKeyState) address(name string) (string, morpheme.IndexKind, bool) {
	s := k.index
	if len(name) == 0 || len(name) > 2*morpheme.MaxVerifySpanBytes+2 || s.invalid || k.suspicious() || k.shape&0xff00 != 0 {
		return "", 0, false
	}
	// The original shape counts ASCII letters, digits, dots and
	// underscores. Allow exactly the two bracket bytes to be uncounted.
	plain := int(byte(k.shape)) + int(byte(k.shape>>16)) + int(byte(k.shape>>24))
	n := len(name)
	kind := morpheme.IndexScalar
	if s.open {
		if !s.closed || plain+2 != n {
			return "", 0, false
		}
		n -= int(s.width) + 2
		kind = morpheme.IndexAppend
		if s.member {
			kind = morpheme.IndexMember
		} else if s.width != 0 {
			kind = morpheme.IndexExplicit
		}
	} else if plain != n {
		return "", 0, false
	}
	if n <= 0 || n > morpheme.MaxVerifySpanBytes || !isASCIIAlpha(name[0]) && name[0] != '_' {
		return "", 0, false
	}
	return name[:n], kind, true
}

// One ledger per framed collection. A slot refers only to a previously
// admitted field. Nothing from a value is concatenated with another
// field, and an omitted, transformed or uncertain pair revokes the proof.
type indexedParams struct {
	order              morpheme.IndexOrder
	names              [morpheme.MaxSymbolSlots]string
	count, replacement int
	setting            uint8
	settingAt          int
}

func (a *indexedParams) record(k *httpKeyState, b *httpParamBatch, i int, seen segmentFlags) bool {
	if len(b.slots) != i+1 || seen&(segmentInspected|segmentOtherComponent|segmentPercent|segmentPlus) != segmentInspected {
		return false
	}
	f := &b.slots[i]
	if len(f.value) == 0 || len(f.value) > morpheme.MaxVerifySpanBytes || len(b.rawSlices[i]) != len(f.value) {
		return false
	}
	root, kind, valid := k.address(f.name)
	if !valid {
		return false
	}
	owner := a.identity(root)
	slot := k.index.slot
	if kind == morpheme.IndexMember {
		slot = uint32(a.identity(f.name[len(root)+1 : len(f.name)-1]))
	}
	prev, ok := a.order.Record(owner, kind, slot, i)
	if ok && prev >= 0 && a.replacement == 0 && b.slots[prev].value != f.value {
		a.replacement = i + 1
	}
	if ok && kind == morpheme.IndexScalar && a.setting == 0 {
		if first, known := a.order.FirstScalar(owner); known && first != i &&
			authorityConflict([]byte(root), b.rawSlices[first], b.rawSlices[i]) {
			a.setting, a.settingAt = owner, i+1
		}
	}
	return ok
}

// Publish a scalar pair only if it stayed scalar through the last key.
// Existing indexed evidence has priority over contextual alternatives.
func (a *indexedParams) selectedReplacement() int {
	if a.replacement != 0 {
		return a.replacement
	}
	if _, ok := a.order.FirstScalar(a.setting); ok {
		return a.settingAt
	}
	return 0
}

func (a *indexedParams) identity(s string) uint8 {
	for i := 0; i < a.count; i++ {
		if a.names[i] == s {
			return uint8(i + 1)
		}
	}
	if a.count == len(a.names) {
		return 0
	}
	a.names[a.count] = s
	a.count++
	return uint8(a.count)
}
