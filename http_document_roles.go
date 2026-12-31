//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Defer only the interpretation of a metadata name. Like any other
// untrusted value it is scored immediately. An owner can qualify it after
// the value, or after a nested child. No key or value is retained here.
type documentNames struct {
	active            []nameScope
	pending, accepted []int
}
type nameScope struct {
	id, base          int
	position, ordinal int
	seen              uint8
	schema            bool
}

func (d *documentNames) reset() {
	d.active = d.active[:0]
	d.pending = d.pending[:0]
	d.accepted = d.accepted[:0]
}
func (d *documentNames) leave() {
	n := len(d.active) - 1
	x := d.active[n]
	d.active = d.active[:n]
	if x.seen&vecplan.JSONKeyRepeated == 0 && x.position > 0 {
		d.pending = append(d.pending, x.position-1)
	}
	// An explicit local vocabulary, valid or invalid, hides its parent.
	if x.seen&vecplan.JSONContextKey != 0 || n == 0 {
		if x.schema && x.seen&vecplan.JSONKeyRepeated == 0 {
			d.accepted = append(d.accepted, d.pending[x.base:]...)
		}
		d.pending = d.pending[:x.base]
	}
}

func (d *documentNames) name(f *FieldResult) bool {
	id := f.Identity
	sc := id.Scope
	if sc.Tag != plans.JSONObjectScope || sc.ID == 0 {
		return false
	}
	// Every enclosing object has already committed the key which opened
	// its child. Arrays have no such key and do not establish a vocabulary.
	for len(d.active) > 0 {
		top := d.active[len(d.active)-1].id
		if top == sc.ID || top == sc.Owner {
			break
		}
		d.leave()
	}
	if len(d.active) == 0 || d.active[len(d.active)-1].id != sc.ID {
		d.active = append(d.active, nameScope{id: sc.ID, base: len(d.pending)})
	}
	x := &d.active[len(d.active)-1]
	tag := vecplan.JSONKeyRole(f.Signals.Key.Spelling)
	if tag == 0 {
		return false
	}
	if x.seen&tag != 0 || id.Discontinuous || f.Role != plans.JSONName || f.Facts.Raw.Status != 0 {
		x.seen |= vecplan.JSONKeyRepeated
	}
	x.seen |= tag
	if tag == vecplan.JSONTypeKey {
		x.ordinal = id.Ordinal
	}
	return tag == vecplan.JSONTypeKey
}

func (d *documentNames) observe(f *FieldResult, index int, all []httpFieldMeta) {
	id := f.Identity
	if len(d.active) == 0 || id.Part != plans.FlowJSONString || id.Discontinuous || f.Role != plans.JSONString || f.Facts.Raw.Status != 0 || f.Facts.Status != 0 || f.Spelling.Sampled || f.Spelling.Reduced {
		return
	}
	x := &d.active[len(d.active)-1]
	if x.id != id.Scope.ID || x.seen&vecplan.JSONKeyRepeated != 0 {
		return
	}
	forms := f.Signals.valueSpelling
	if !forms.Present {
		return
	}
	role := vecplan.JSONValueForms(forms.Forms)
	switch vecplan.JSONKeyRole(f.Signals.Key.Spelling) {
	case vecplan.JSONContextKey:
		x.schema = role.Context(f.Facts.Raw.Bytes)
	case vecplan.JSONTypeKey:
		if role.Type() && index != 0 && id.Parent == x.ordinal && id.Ordinal == x.ordinal+1 {
			prev := &all[index-1]
			if prev.container == httpJSON && prev.component == httpNameOnly && prev.scope == x.id && !prev.truncated {
				x.position = index
			}
		}
	}
}

func (d *documentNames) finish(fields []httpFieldMeta, complete bool) {
	if complete {
		for len(d.active) > 0 {
			d.leave()
		}
		for _, i := range d.accepted {
			fields[i].identifier = true
		}
	}
	d.reset()
}
