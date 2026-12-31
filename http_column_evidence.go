//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The execution record and the parameter view are independent projections
// of a single delivery. Even a field below the selection cut contributes.
type fieldProvenance struct {
	width    int
	tracks   bool
	relation ragel.ViewRelation
	activity ragel.RegionActivity
}

func (f *fieldProvenance) apply(m *httpFieldMeta, trace *FieldExecution, limit int) bool {
	if trace != nil {
		*trace = FieldExecution{}
		if f.width > 0 {
			a := f.activity
			*trace = FieldExecution{Route: "stream", Minirehs: true, Decoded: a.Decoded, Layers: a.Layers, Morpheme: a.Morpheme, Status: a.Status, RawHits: a.RawHits, NormHits: a.DecodedHits}
		}
	}
	if f.tracks {
		m.capture(f.relation)
	}
	if limit > 0 && f.width > limit {
		m.truncated = true
		return true
	}
	return false
}

// Short control fields are interpreted only when the aligned positions,
// complete carrier and role are all available. The result describes a
// marker position, with zero reserved for an absent proof.
type binaryColumn struct {
	positions                  ragel.ShortLayout
	raw, norm                  ragel.ViewProfile
	edits                      ragel.TransformProfile
	known, clearRaw, clearNorm bool
}

func (c *binaryColumn) committedMarker(index, width int, m *httpFieldMeta) int {
	p := &c.positions
	if !c.known || width < 1 || int(p.Width) != width || c.raw.Width != width || !c.clearRaw || m.truncated || m.conflict || m.identifier || m.filename || m.overflow || m.broken || m.component != httpValueOnly {
		return 0
	}
	last := uint8(1) << (width - 1)
	nulls := c.edits.Null
	switch {
	case m.container == httpOpaque:
		if width < 2 || width > 5 || !p.DirectTail || !p.Aligned || !c.clearNorm || nulls != 1 || c.edits.Control != 1 || c.raw.Letters != width-1 || c.norm.Letters != width-1 || c.norm.Spaces != 1 || p.Raw[fieldplan.LayoutZero] != last || p.Decoded[fieldplan.LayoutSpace]&last == 0 {
			return 0
		}
	case m.container == httpRPC && m.rpcField && c.raw.UTF8:
		if width == 1 && nulls == 0 && c.edits.Control == 1 && p.Raw[fieldplan.LayoutControl] == 1 {
			return index + 1
		}
		if (width != 4 && width != 8) || !p.Aligned || !c.clearNorm || !c.norm.UTF8 || nulls < width-2 || nulls >= width || c.edits.Control != width-1 || c.raw.Letters != 0 || c.raw.High != 0 {
			return 0
		}
		if p.Raw[fieldplan.LayoutAssignment]|p.Raw[fieldplan.LayoutPunct]|p.Raw[fieldplan.LayoutLine] != 0 || p.Raw[fieldplan.LayoutPrint]&last == 0 {
			return 0
		}
		prefix := uint8(1<<nulls - 1)
		tail := uint8(1<<width-1) &^ prefix
		if p.Raw[fieldplan.LayoutZero] != prefix || p.Decoded[fieldplan.LayoutSpace]&prefix != prefix || p.Equal&tail != tail {
			return 0
		}
	default:
		return 0
	}
	return index + 1
}
