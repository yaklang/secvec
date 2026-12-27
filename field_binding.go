package secvec

import "github.com/yaklang/minirehs/ragel"

type bindingRole uint8

const (
	bindingReady bindingRole = 1 << iota
	bindingBean
	bindingPrototype
	bindingJava
	bindingDollar
	bindingType = bindingJava | bindingDollar
)

func (k bindingRole) affectsValue() bool { return k&(bindingType|bindingPrototype) != 0 }

func bindingOf(key string) bindingRole {
	n := len(key)
	if n < 5 || n < 9 && key[n-1] != 'e' && key[n-1] != 's' {
		return bindingReady
	}
	_, c := bindingKeys.WordClasses(key)
	return bindingClass(n, c)
}

func bindingClass(n int, c ragel.Class) bindingRole {
	v := bindingReady
	if c&keyJava != 0 {
		v |= bindingJava
	}
	if c&keyDollar != 0 {
		v |= bindingDollar
	}
	switch {
	case n >= 14 && c&keyBracket != 0 || c&(keyClass|keyLeadingDot) == keyClass:
		v |= bindingBean | bindingPrototype
	case c&keyUnderscore != 0:
		if n == 9 || c&keySeparator != 0 {
			v |= bindingPrototype
		}
	case n >= len("constructorprototype") && c&(keyCtor|keyProto) == keyCtor|keyProto:
		v |= bindingPrototype
	}
	return v
}

func (m *httpFieldMeta) binding(name string) bindingRole {
	if m.nameBinding == 0 {
		n := len(name)
		if n < 5 || n < 9 && name[n-1] != 'e' && name[n-1] != 's' {
			m.nameBinding = bindingReady
			m.nameUses = keyUses(nameForms.Classify([]byte(name)))
		} else {
			_, classes, forms := bindingKeys.ClassifyString(name)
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
