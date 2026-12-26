package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// The original shape counts letters, digits, dots and underscores. Each
// closed subscript accounts for exactly two additional bytes. Its inner
// span and numeric slot were captured in the framer's original walk.
func formAddress(s *ragel.FormIndex, f ragel.NameFacts, name string) (string, bool) {

	if len(name) == 0 || len(name) > 255 || s.Invalid || f.Contains || f.Shape&0xff00 != 0 {
		return "", false
	}
	plain := int(byte(f.Shape)) + int(byte(f.Shape>>16)) + int(byte(f.Shape>>24))
	n := len(name) - int(s.Bytes)
	if s.Joins != 0 && s.Depth != 0 || plain+int(s.Joins)+2*int(s.Depth) != len(name) || n <= 0 || n > morpheme.MaxVerifySpanBytes || !isASCIIAlpha(name[0]) && name[0] != '_' {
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

func (a *indexedParams) record(k *ragel.FormIndex, key ragel.NameFacts, name string, b *httpParamBatch, i int, seen segmentFlags, rooted bool) bool {
	if len(b.slots) != i+1 || seen&(segmentInspected|segmentOtherComponent|segmentPercent|segmentPlus) != segmentInspected {
		return false
	}
	f := &b.slots[i]
	if len(f.value) == 0 || len(f.value) > morpheme.MaxVerifySpanBytes || len(b.rawSlices[i]) != len(f.value) {
		return false
	}
	root, valid := formAddress(k, key, name)
	if !valid {
		return false
	}
	owner := a.identity(root)
	if rooted || k.Joins != 0 {
		return k.Depth == 0 && a.order.Isolate(owner)
	}
	var path [morpheme.MaxExprStackDepth]morpheme.IndexStep
	off := len(root)
	for j, part := range k.Parts[:k.Depth] {
		t := &path[j]
		switch {
		case part.Member:
			t.Kind = morpheme.IndexMember
			t.Slot = uint32(a.identity(name[off+1 : off+1+int(part.Width)]))
		case part.Width != 0:
			t.Kind, t.Slot = morpheme.IndexExplicit, part.Slot
		default:
			t.Kind = morpheme.IndexAppend
		}
		off += int(part.Width) + 2
	}
	prev, ok := a.order.RecordPath(owner, path[:k.Depth], i)
	if ok && prev >= 0 && a.replacement == 0 && b.slots[prev].value != f.value {
		a.replacement = i + 1
	}
	if ok && k.Depth == 0 && a.setting == 0 {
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
