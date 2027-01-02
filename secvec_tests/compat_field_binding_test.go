package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestFieldNameBinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		bits vecplan.Binding
	}{
		{"", 0}, {"@type", vecplan.BindingJava}, {"notes.@class", vecplan.BindingJava}, {"notes.__type", vecplan.BindingDollar}, {"$type", vecplan.BindingDollar},
		{"prefix$class", 0}, {"suffix.$Type", 0}, {"notes.@type.more", 0}, {"example.__type2", 0},
		{"a[prototype][", 0}, {"ab[PROTOTYPE][", vecplan.BindingBean | vecplan.BindingPrototype},
		{".class.module.classloader.field", 0}, {"a.class.module.classLoader.note", vecplan.BindingBean | vecplan.BindingPrototype},
		{"__PROTO__", vecplan.BindingPrototype}, {"__proto__x", 0}, {"__proto__.@type", vecplan.BindingPrototype | vecplan.BindingJava},
		{"prototypeConstructor", vecplan.BindingPrototype}, {"prototypeConstruct", 0},
	} {
		var meta vecplan.NameFacts
		expected := tc.bits | vecplan.BindingReady
		if got := meta.Resolve(tc.name); got != expected || meta.Binding != expected || meta.Resolve(tc.name) != expected {
			t.Errorf("%q got %x expected %x", tc.name, got, expected)
		}
	}
}

func TestNameUsesAndBindingShareField(t *testing.T) {
	for _, tc := range []struct {
		name string
		uses vecplan.NameUse
	}{
		{"", 0}, {"u", vecplan.UsePassive | vecplan.UseURL}, {"GOTO", vecplan.UseURL | vecplan.UseRoute},
		{"target", vecplan.UseRoute | vecplan.UseNavigation}, {"Target_UrL", vecplan.UseFetch | vecplan.UsePassive},
		{"return_to", vecplan.UseNavigation | vecplan.UseRoute}, {"redirectURI", vecplan.UseRoute},
		{"Success-To", vecplan.UseRoute}, {"failure", 0}, {"continue__url", 0},
		{"to", vecplan.UseURL}, {"go-to", 0}, {"image", vecplan.UsePassive},
		{"lang", vecplan.UseMetadata}, {"text", vecplan.UseDirective}, {"Text", 0},
		{"service_url", vecplan.UseFetch}, {"nex\xffT", 0}, {"target.@type", 0},
	} {
		var m vecplan.NameFacts
		if m.HasUse(tc.name, vecplan.UseTarget) != (tc.uses&vecplan.UseTarget != 0) || m.Uses != tc.uses || m.Resolve(tc.name) != vecplan.FieldBinding(tc.name) {
			t.Errorf("%q name use %x, want %x", tc.name, m.Uses, tc.uses)
		}
		if got := vecplan.NameForms([]byte(tc.name))&vecplan.UseRoute != 0; got != (tc.uses&vecplan.UseRoute != 0) {
			t.Errorf("%q standalone use %t", tc.name, got)
		}
	}
}

func TestFieldNameBindingShort(t *testing.T) {
	for _, prefix := range []string{"", "a", "a.", "ab.", "F", "f", "\xff"} {
		for _, suffix := range []string{"", "ile", "ooD", "ilex", "type", "class", "@class", "@type", "$type", "__type", "@Type", "@CLASS", "__proto__", "url", "lang", "target"} {
			key := prefix + suffix
			_, classes, forms := vecplan.FieldNames().ClassifyString(key)
			want := vecplan.ProjectName(len(key), classes, forms).Binding
			var m vecplan.NameFacts
			if m.Resolve(key) != want || m.Uses != vecplan.NameUse(forms) || vecplan.FieldBinding(key) != want {
				t.Fatalf("binding %q got %x/%x want %x/%x", key, m.Binding, m.Uses, want, forms)
			}
		}
	}
}
