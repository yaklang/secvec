package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Only consumers of detailed value statistics attach this subscription.
// A rank decision can use a projected ticket only after its required
// payload and value facts have both been committed for the same span.
type rankedValueDetails interface {
	subscribeForm(*ragel.FormProjection) error
	subscribeList(*ragel.ListProjection) error
	measureValue(id, ordinal, start, end int) (ok, same bool)
}

// The value must own exactly this physical slot. A pair, a dropped value,
// a quoted envelope or a same-sized neighbour cannot reuse its projection.
func (b *httpParamBatch) saveField(i, start int, f *ragel.FieldFacts) {
	if ragel.WorkEnabled && b.regions != nil && b.regions.work != nil {
		b.regions.work.framed(i, b, f)
	}
	if f == nil || len(b.slots) != i+1 || len(b.rawSlices) != i+1 || f.RawStart != start || f.RawEnd-start != len(b.rawSlices[i]) {
		return
	}
	if b.regions == nil {
		// Dissections request a value prefix. Joint bindings, substitutions
		// with another spelling policy and interrupted fields own separate
		// evidence. Never attach an adjacent value to such an occurrence.
		if b.current.component != httpValueOnly || b.current.broken || b.current.truncated ||
			b.current.formPlus && f.Derived.View != ragel.FormView || f.Status != 0 {
			return
		}
		var p projector.Field
		if !projector.Compose(f, &p) {
			return
		}
		b.committed = append(b.committed, p)
		b.projectedSlots = append(b.projectedSlots, i)
		b.rawSlices[i] = nil
		return
	}
	if b.views == nil || f.RawEnd-start != b.views.fields[i].rawWidth {
		return
	}
	if ragel.WorkEnabled && b.regions.work != nil {
		m := b.regions.work
		m.add("value-span", b.slots[i].loc, f.Raw.Bytes)
		m.spans = append(m.spans, framedWork{index: i, start: start, width: f.Raw.Bytes, loc: b.slots[i].loc})
	}
	forms := f.Raw.Terminal.Forms
	if forms&vecplan.RankedTextForms == 0 {
		if ragel.WorkEnabled && b.regions.work != nil {
			b.regions.work.add("form-rejected", b.slots[i].loc, f.Raw.Bytes)
		}
		return
	}
	var p projector.Field
	if !projector.Compose(f, &p) {
		if ragel.WorkEnabled && b.regions.work != nil {
			b.regions.work.add("compose-rejected", b.slots[i].loc, f.Raw.Bytes)
		}
		return
	}
	if d := b.regions.valueDetails; d != nil {
		ok, same := d.measureValue(len(b.committed), i, p.Start, p.End)
		if !ok {
			b.stats.mark(HTTPFieldDecodeLimit)
			return
		}
		b.views.fields[i].repeatsProjection = same
	}
	b.committed = append(b.committed, p)
	b.views.fields[i].projectionID = len(b.committed)
}
