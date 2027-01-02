package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Binding records field-name roles independently of the value or its views.
// BindingReady distinguishes a completed empty set from an unread name.
type Binding uint8

const (
	BindingReady Binding = 1 << iota
	BindingBean
	BindingPrototype
	BindingJava
	BindingDollar
	BindingFileLead
	BindingType = BindingJava | BindingDollar
)

// Whole-name forms have independent outputs. A name may have more
// than one use. In particular a resource key need not initiate navigation.
type NameUse uint8

const (
	UseRoute NameUse = 1 << iota
	UseNavigation
	UseURL
	UsePassive
	UseFetch
	UseMetadata
	UseDirective
	UseReserved
	UseTarget      = UseNavigation | UseURL
	UseDestination = UseRoute | UseTarget | UsePassive | UseFetch
)

// NameFacts belongs to exactly one name. Reset it before moving to a
// sibling, even when the value or a projected view is shared.
type NameFacts struct {
	Binding Binding
	Uses    NameUse
}

// FieldNames is the shared, immutable word and whole-name declaration.
// Stream consumers can pass the committed classes and forms to ProjectName.
func FieldNames() *ragel.TextPlan { return fieldplan.BindingKeys() }

// NameForms is the whole-name projection for a caller with no word demand.
func NameForms(b []byte) NameUse { return NameUse(fieldplan.NameForms().Classify(b)) }

// FieldBinding is the word-only projection for a standalone immutable name.
func FieldBinding(name string) Binding {
	if len(name) < 4 {
		return BindingReady
	}
	_, c := FieldNames().WordClasses(name)
	return projectBinding(len(name), c)
}

// ProjectName requires no original bytes and does not run a matcher.
func ProjectName(n int, c ragel.Class, forms uint64) NameFacts {
	return NameFacts{Binding: projectBinding(n, c), Uses: NameUse(forms)}
}

func (f *NameFacts) Reset() { *f = NameFacts{} }

// Resolve observes the complete name once. Names below four bytes cannot
// carry binding roles. Whole-name forms remain meaningful for short keys.
func (f *NameFacts) Resolve(name string) Binding {
	if f.Binding == 0 {
		if len(name) < 4 {
			f.Binding = BindingReady
			f.Uses = NameUse(fieldplan.NameForms().ClassifyString(name))
		} else {
			_, classes, forms := FieldNames().ClassifyString(name)
			*f = ProjectName(len(name), classes, forms)
		}
	}
	return f.Binding
}
func (f *NameFacts) HasUse(name string, want NameUse) bool {
	if f.Binding == 0 {
		f.Resolve(name)
	}
	return f.Uses&want != 0
}

func projectBinding(n int, c ragel.Class) Binding {
	v := BindingReady
	if n == 4 && c&fieldplan.KeyFileLead != 0 {
		v |= BindingFileLead
	}
	if c&fieldplan.KeyJava != 0 {
		v |= BindingJava
	}
	if c&fieldplan.KeyDollar != 0 {
		v |= BindingDollar
	}
	switch {
	case n >= 14 && c&fieldplan.KeyBracket != 0 || c&(fieldplan.KeyClass|fieldplan.KeyLeadingDot) == fieldplan.KeyClass:
		v |= BindingBean | BindingPrototype
	case c&fieldplan.KeyUnderscore != 0:
		if n == 9 || c&fieldplan.KeySeparator != 0 {
			v |= BindingPrototype
		}
	case n >= len("constructorprototype") && c&(fieldplan.KeyCtor|fieldplan.KeyProto) == fieldplan.KeyCtor|fieldplan.KeyProto:
		v |= BindingPrototype
	}
	return v
}
