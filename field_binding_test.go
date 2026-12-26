package secvec

import "testing"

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
