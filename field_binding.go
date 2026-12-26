package secvec

import "github.com/yaklang/minirehs/ragel"

// A field name has one spelling, independent of how many views of the
// value are inspected. The last component uses case-sensitive spellings.
// Marker classes and lexical witnesses are separate facts.
const (
	keyBracket ragel.Class = 1 << iota
	keyClass
	keyUnderscore
	keyCtor
	keyProto
	keySeparator
	keyLeadingDot
	keyJava
	keyDollar
)

var bindingKeys = func() *ragel.TextPlan {
	var words []ragel.Word
	add := func(class ragel.Class, mode ragel.WordMatch, fold bool, terms ...string) {
		for _, s := range terms {
			words = append(words, ragel.Word{ID: ragel.WordID(len(words) + 1), Text: s, Match: mode, FoldASCII: fold, Class: class})
		}
	}
	add(keyBracket, ragel.WordContains, true, "[prototype][")
	add(keyClass, ragel.WordContains, true, "class.module.classloader.")
	add(keyUnderscore, ragel.WordContains, true, "__proto__")
	add(keyCtor, ragel.WordContains, true, "constructor")
	add(keyProto, ragel.WordContains, true, "prototype")
	add(keySeparator, ragel.WordContains, false, "[", "]", ".", ":", "\"", "'", "%")
	add(keyLeadingDot, ragel.WordPrefix, false, ".")
	add(keyJava, ragel.WordExact, false, "@type", "@class")
	add(keyJava, ragel.WordSuffix, false, ".@type", ".@class")
	add(keyDollar, ragel.WordExact, false, "$type", "__type")
	add(keyDollar, ragel.WordSuffix, false, ".$type", ".__type")
	p, err := ragel.CompileTextPlan(ragel.TextSpec{Words: words, Forms: nameForms})
	if err != nil {
		panic(err)
	}
	return p
}()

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
