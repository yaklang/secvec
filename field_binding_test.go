package secvec

import (
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestFieldNameBinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		bits bindingRole
	}{
		{"", 0}, {"@type", bindingJava}, {"notes.@class", bindingJava}, {"notes.__type", bindingDollar}, {"$type", bindingDollar},
		{"prefix$class", 0}, {"suffix.$Type", 0}, {"notes.@type.more", 0}, {"example.__type2", 0},
		{"a[prototype][", 0}, {"ab[PROTOTYPE][", bindingBean | bindingPrototype},
		{".class.module.classloader.field", 0}, {"a.class.module.classLoader.note", bindingBean | bindingPrototype},
		{"__PROTO__", bindingPrototype}, {"__proto__x", 0}, {"__proto__.@type", bindingPrototype | bindingJava},
		{"prototypeConstructor", bindingPrototype}, {"prototypeConstruct", 0},
	} {
		var meta httpFieldMeta
		expected := tc.bits | bindingReady
		if got := meta.binding(tc.name); got != expected || meta.nameBinding != expected || meta.binding(tc.name) != expected {
			t.Errorf("%q got %x expected %x", tc.name, got, expected)
		}
	}
}

func TestNameUsesAndBindingShareField(t *testing.T) {
	for _, tc := range []struct {
		name string
		uses keyUses
	}{
		{"", 0}, {"u", usePassive | useURL}, {"GOTO", useURL | useRoute},
		{"target", useRoute | useNavigation}, {"Target_UrL", useFetch | usePassive},
		{"return_to", useNavigation | useRoute}, {"redirectURI", useRoute},
		{"Success-To", useRoute}, {"failure", 0}, {"continue__url", 0},
		{"to", useURL}, {"go-to", 0}, {"image", usePassive},
		{"lang", useMetadata}, {"text", useDirective}, {"Text", 0},
		{"service_url", useFetch}, {"nex\xffT", 0}, {"target.@type", 0},
	} {
		var m httpFieldMeta
		if m.hasNameUse(tc.name, useTarget) != (tc.uses&useTarget != 0) || m.nameUses != tc.uses || m.binding(tc.name) != bindingOf(tc.name) {
			t.Errorf("%q name use %x, want %x", tc.name, m.nameUses, tc.uses)
		}
		if got := routingKey([]byte(tc.name)); got != (tc.uses&useRoute != 0) {
			t.Errorf("%q standalone use %t", tc.name, got)
		}
	}
}

func TestFieldNameBindingShort(t *testing.T) {
	for _, prefix := range []string{"", "a", "a.", "ab.", "F", "f", "\xff"} {
		for _, suffix := range []string{"", "ile", "ooD", "ilex", "type", "class", "@class", "@type", "$type", "__type", "@Type", "@CLASS", "__proto__", "url", "lang", "target"} {
			key := prefix + suffix
			_, classes, forms := fieldplan.BindingKeys().ClassifyString(key)
			want := bindingClass(len(key), classes)
			var m httpFieldMeta
			if m.binding(key) != want || m.nameUses != keyUses(forms) || bindingOf(key) != want {
				t.Fatalf("binding %q got %x/%x want %x/%x", key, m.nameBinding, m.nameUses, want, forms)
			}
		}
	}
}
