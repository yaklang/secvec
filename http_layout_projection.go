//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A logical field may use only its own layout proof. Short binary
// candidates have fixed width, independent chain and mapping obligations.
// A missing class observation cannot certify a layout.
type fieldLayout struct {
	shape               ragel.ShortLayout
	raw, norm           ragel.ViewProfile
	marks               ragel.TransformProfile
	rawClear, normClear bool
}

func (x *fieldLayout) bind(o ragel.RegionOutput) {
	*x = fieldLayout{}
	meta := o.Meta()
	if meta.Base64Len != 0 {
		return
	}
	facts := o.Facts()
	shape, ok := fieldplan.ShortLayout().Capture(facts)
	if !ok {
		return
	}
	x.raw, ok = facts.Profile(ragel.TrackRaw)
	if !ok {
		return
	}
	x.marks, ok = facts.Transforms()
	if !ok {
		return
	}
	x.norm, _ = facts.Profile(ragel.TrackDecoded)
	x.rawClear = meta.RawChainFree
	x.normClear = meta.DecodedChainFree
	x.shape = shape
}

func (x *fieldLayout) terminator(n int) bool {
	if n < 2 || n > 5 || x.raw.Width != n || x.shape.Width != uint8(n) || !x.shape.DirectTail {
		return false
	}
	last := uint8(1) << (n - 1)
	return x.shape.Raw[fieldplan.LayoutZero]&last != 0 && x.raw.Letters == n-1 &&
		x.marks.Null == 1 && x.marks.Control == 1 && x.shape.Aligned &&
		x.norm.Letters == n-1 && x.norm.Spaces == 1 && x.shape.Decoded[fieldplan.LayoutSpace]&last != 0 && x.rawClear && x.normClear
}

func (x *fieldLayout) padded(n int) bool {
	r := x.shape.Raw
	if n != 4 && n != 8 || x.marks.Null < n-2 || x.marks.Null >= n || x.marks.Control != n-1 ||
		x.raw.Letters != 0 || x.raw.High != 0 || !x.shape.Aligned || !x.norm.UTF8 ||
		r[fieldplan.LayoutPunct]|r[fieldplan.LayoutAssignment]|r[fieldplan.LayoutLine] != 0 || !x.rawClear || !x.normClear {
		return false
	}
	prefix := uint8((1 << x.marks.Null) - 1)
	tail := uint8((1<<n)-1) &^ prefix
	return r[fieldplan.LayoutZero] == prefix && x.shape.Decoded[fieldplan.LayoutSpace]&prefix == prefix &&
		x.shape.Equal&tail == tail && r[fieldplan.LayoutPrint]&(1<<(n-1)) != 0
}

func (x *fieldLayout) marker(i, prev, terminal, width int, m *httpFieldMeta) int {
	if x.shape.Width == 0 || int(x.shape.Width) != width || m.component != httpValueOnly ||
		m.truncated || m.conflict || m.broken || m.identifier || m.overflow || m.filename {
		return 0
	}
	if m.container == httpOpaque && width == terminal && x.terminator(width) {
		return i + 1
	}
	if m.container != httpRPC || !m.rpcField || !x.raw.UTF8 {
		return 0
	}
	if x.marks.Null != 0 || x.marks.Decoded {
		if prev <= 0 && x.padded(width) {
			return i + 1
		}
		return 0
	}
	if width == 1 && x.shape.Raw[fieldplan.LayoutControl] != 0 && x.marks.Control == 1 && prev <= 0 {
		return i + 1
	}
	if width != 4 && width != 8 || x.raw.High+x.raw.Digits == 0 || x.marks.Control == 0 || !x.rawClear {
		return 0
	}
	text := x.shape.Raw[fieldplan.LayoutText]
	if text&(text>>1)&(text>>2) != 0 || x.shape.Raw[fieldplan.LayoutPunct] != 0 {
		return 0
	}
	if prev > 0 {
		return prev
	}
	return packedRPCPrefix
}
