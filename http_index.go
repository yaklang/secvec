package secvec

import "github.com/yaklang/secvec/morpheme"

// Accumulated by httpKeyState while the framer is already visiting
// the name. Subscripts may be empty, canonical decimals or simple names.
type indexPart struct {
	slot   uint32
	width  uint8
	member bool
}

type indexSuffix struct {
	parts                 [morpheme.MaxExprStackDepth]indexPart
	bytes                 uint16
	depth                 uint8
	open, closed, invalid bool
}

func (s *indexSuffix) observe(c byte) {
	if s.invalid {
		return
	}
	s.bytes++
	if !s.open || s.closed {
		if c != '[' || int(s.depth) == len(s.parts) {
			s.invalid = true
			return
		}
		s.open, s.closed = true, false
		s.depth++
		return
	}
	p := &s.parts[s.depth-1]
	switch {
	case c == ']':
		s.closed = true
	case c == '[' || p.width == morpheme.MaxVerifySpanBytes:
		s.invalid = true
	case p.member || p.width == 0 && (isASCIIAlpha(c) || c == '_'):
		p.member = true
		p.width++
	case c < '0' || c > '9' || p.width != 0 && p.slot == 0 || p.slot > ((1<<31)-1-uint32(c-'0'))/10:
		s.invalid = true
	default:
		p.slot = p.slot*10 + uint32(c-'0')
		p.width++
	}
}

// The original shape counts letters, digits, dots and underscores. Each
// closed subscript accounts for exactly two additional bytes. Its inner
// span and numeric slot were captured in the framer's original walk.
func (k *httpKeyState) address(name string) (string, bool) {
	s := &k.index
	if len(name) == 0 || len(name) > 255 || s.invalid || s.open && !s.closed || k.suspicious() || k.shape&0xff00 != 0 {
		return "", false
	}
	plain := int(byte(k.shape)) + int(byte(k.shape>>16)) + int(byte(k.shape>>24))
	n := len(name) - int(s.bytes)
	if k.afterJoin || k.joins != 0 && s.depth != 0 || plain+int(k.joins)+2*int(s.depth) != len(name) || n <= 0 || n > morpheme.MaxVerifySpanBytes || !isASCIIAlpha(name[0]) && name[0] != '_' {
		return "", false
	}
	return name[:n], true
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

func (a *indexedParams) record(k *httpKeyState, name string, b *httpParamBatch, i int, seen segmentFlags, rooted bool) bool {
	if len(b.slots) != i+1 || seen&(segmentInspected|segmentOtherComponent|segmentPercent|segmentPlus) != segmentInspected {
		return false
	}
	f := &b.slots[i]
	if len(f.value) == 0 || len(f.value) > morpheme.MaxVerifySpanBytes || len(b.rawSlices[i]) != len(f.value) {
		return false
	}
	root, valid := k.address(name)
	if !valid {
		return false
	}
	owner := a.identity(root)
	if rooted || k.joins != 0 {
		return k.index.depth == 0 && a.order.Isolate(owner)
	}
	var path [morpheme.MaxExprStackDepth]morpheme.IndexStep
	off := len(root)
	for j, part := range k.index.parts[:k.index.depth] {
		t := &path[j]
		switch {
		case part.member:
			t.Kind = morpheme.IndexMember
			t.Slot = uint32(a.identity(name[off+1 : off+1+int(part.width)]))
		case part.width != 0:
			t.Kind, t.Slot = morpheme.IndexExplicit, part.slot
		default:
			t.Kind = morpheme.IndexAppend
		}
		off += int(part.width) + 2
	}
	prev, ok := a.order.RecordPath(owner, path[:k.index.depth], i)
	if ok && prev >= 0 && a.replacement == 0 && b.slots[prev].value != f.value {
		a.replacement = i + 1
	}
	if ok && k.index.depth == 0 && a.setting == 0 {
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
