package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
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

func (k bindingRole) affectsValue() bool { return k&(bindingType|bindingPrototype) != 0 }

func bindingOf(key string) bindingRole {
	n := len(key)
	if n != 4 && (n < 5 || n < 9 && key[n-1] != 'e' && key[n-1] != 's') {
		return bindingReady
	}
	_, c := fieldplan.BindingKeys().WordClasses(key)
	return bindingClass(n, c)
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
		n := len(name)
		if n != 4 && (n < 5 || n < 9 && name[n-1] != 'e' && name[n-1] != 's') {
			m.nameBinding = bindingReady
			m.nameUses = keyUses(fieldplan.NameForms().Classify([]byte(name)))
		} else {
			_, classes, forms := fieldplan.BindingKeys().ClassifyString(name)
			m.nameBinding = bindingClass(n, classes)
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
