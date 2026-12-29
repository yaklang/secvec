package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/internal/httpplan"
)

type bindingRole uint8

const (
	bindingReady bindingRole = 1 << iota
	bindingBean
	bindingPrototype
	bindingJava
	bindingDollar
	bindingFileLead
	bindingType = bindingJava | bindingDollar
)

type reqHeaderBindingEntry struct {
	binding bindingRole
	uses    keyUses
}

var staticReqHeaderBinding = func() []reqHeaderBindingEntry {
	rp := httpplan.RequestHeaderPlan()
	out := make([]reqHeaderBindingEntry, 1)
	for id := uint16(1); ; id++ {
		name := rp.Name(id)
		if name == "" {
			break
		}
		_, classes, forms := fieldplan.BindingKeys().ClassifyString(name)
		out = append(out, reqHeaderBindingEntry{
			binding: bindingClass(len(name), classes),
			uses:    keyUses(forms),
		})
	}
	return out
}()

func (k bindingRole) affectsValue() bool { return k&(bindingType|bindingPrototype) != 0 }

// Below nine bytes only the four-byte file lead and the case-sensitive
// type/class endings can affect the binding. Name forms are independent.
func shortBinding(key string) (bindingRole, bool) {
	n := len(key)
	if n >= 9 {
		return 0, false
	}
	if n == 4 && key[0]|32 == 'f' {
		return bindingReady | bindingFileLead, true
	}
	if n >= 5 && (key[n-2:] == "pe" || key[n-2:] == "ss") {
		return 0, false
	}
	return bindingReady, true
}

func bindingOf(key string) bindingRole {
	if role, ok := shortBinding(key); ok {
		return role
	}
	_, c := fieldplan.BindingKeys().WordClasses(key)
	return bindingClass(len(key), c)
}

func bindingClass(n int, c ragel.Class) bindingRole {
	v := bindingReady
	if n == 4 && c&fieldplan.KeyFileLead != 0 {
		v |= bindingFileLead
	}
	if c&fieldplan.KeyJava != 0 {
		v |= bindingJava
	}
	if c&fieldplan.KeyDollar != 0 {
		v |= bindingDollar
	}
	switch {
	case n >= 14 && c&fieldplan.KeyBracket != 0 || c&(fieldplan.KeyClass|fieldplan.KeyLeadingDot) == fieldplan.KeyClass:
		v |= bindingBean | bindingPrototype
	case c&fieldplan.KeyUnderscore != 0:
		if n == 9 || c&fieldplan.KeySeparator != 0 {
			v |= bindingPrototype
		}
	case n >= len("constructorprototype") && c&(fieldplan.KeyCtor|fieldplan.KeyProto) == fieldplan.KeyCtor|fieldplan.KeyProto:
		v |= bindingPrototype
	}
	return v
}

func (m *httpFieldMeta) binding(name string) bindingRole {
	if m.nameBinding == 0 {
		if id := int(m.reqHeaderID); id != 0 && id < len(staticReqHeaderBinding) {
			e := staticReqHeaderBinding[id]
			m.nameBinding = e.binding
			m.nameUses = e.uses
			return e.binding
		}
		if role, ok := shortBinding(name); ok {
			m.nameBinding = role
			m.nameUses = keyUses(fieldplan.NameForms().ClassifyString(name))
		} else {
			_, classes, forms := fieldplan.BindingKeys().ClassifyString(name)
			m.nameBinding = bindingClass(len(name), classes)
			m.nameUses = keyUses(forms)
		}
	}
	return m.nameBinding
}

func (m *httpFieldMeta) hasNameUse(name string, want keyUses) bool {
	if m.nameBinding == 0 {
		m.binding(name)
	}
	return m.nameUses&want != 0
}
