package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestClassicalFoldParity(t *testing.T) {
	for _, lit := range []string{"a", "class=", "a.b", "$type", "[]", "\x00", "\xfe", "UPPER", "__proto__"} {
		word := ragel.CompileFoldedLiteral(lit)
		for offset := 0; offset <= 80; offset++ {
			var buf [96]byte
			for i := range buf {
				buf[i] = byte(i*7 + offset)
			}
			copy(buf[offset:], strings.ToUpper(lit))
			for _, n := range []int{63, 64, 65, offset + len(lit), len(buf)} {
				if (word.Canonical() && word.Index(buf[:n]) >= 0) != containsScalarFold(buf[:n], lit) {
					t.Fatalf("offset %d, length %d, literal %q", offset, n, lit)
				}
			}
		}
	}
	// A long immutable key must have the same semantics as a short one.
	for _, key := range []string{"args[__Proto__]", "constructor.prototype", "Constructor[Prototype]"} {
		if !hasPrototypePollutionPath(strings.Repeat("group.", 30) + key) {
			t.Fatal(key)
		}
	}
}

func TestPrototypeKeyAlignment(t *testing.T) {
	const marker = "__PrOtO__"
	for n := len(marker); n <= 21; n++ {
		for start := 0; start+len(marker) <= n; start++ {
			for _, pad := range []string{".", "[", "%", "a", "_", "\xff"} {
				key := strings.Repeat(pad, start) + marker + strings.Repeat(pad, n-start-len(marker))
				want := n == len(marker) || strings.ContainsAny(pad, ".[%")
				if got := hasPrototypePollutionPath(key); got != want {
					t.Fatalf("length %d, offset %d, pad %q: got %v, want %v", n, start, pad, got, want)
				}
			}
		}
	}
	for _, key := range []string{"x._proto__", "_proto__.", ".__pro_to__", ".__proto_", "__pr0to__"} {
		if hasPrototypePollutionPath(key) {
			t.Fatalf("near match %q", key)
		}
	}
	for _, key := range []string{"constructorPrototype", "PROTOTYPEconstructor"} {
		if !hasPrototypePollutionPath(key) {
			t.Fatalf("missed independent marker %q", key)
		}
	}
}

// A conversion of an immutable long key to []byte escaped to the heap
// in the field loop. Keep construction outside the measured section.
func TestClassicalLongKeyAllocations(t *testing.T) {
	prefix := strings.Repeat("profile.properties.", 20)
	keys := []string{prefix + "shipping_address", prefix + "Constructor.Prototype", prefix + "[__PrOtO__]"}
	if n := testing.AllocsPerRun(32, func() {
		for i, k := range keys {
			if hasPrototypePollutionPath(k) != (i > 0) {
				t.Fatal("incorrect key decision", i)
			}
		}
	}); n != 0 {
		t.Fatalf("long key checks allocated %.2f times per group", n)
	}
}

func TestPolymorphicKeyBoundary(t *testing.T) {
	for _, prefix := range []string{"", ".", "key.", "a.b.", "field", strings.Repeat("path.", 64), "路径.字段."} {
		for _, suffix := range []string{"", "@type", "@class", "$type", "__type", "@Class", "x__type", ".@type.", "..$type", "@type\x00"} {
			key := prefix + suffix
			component := key[strings.LastIndexByte(key, '.')+1:]
			java, dollar := isPolymorphicTypeKeyName(key)
			if java != (component == "@type" || component == "@class") ||
				dollar != (component == "$type" || component == "__type") {
				t.Fatalf("unexpected discriminator for %q: %t, %t", key, java, dollar)
			}
		}
	}
}

// Independent scalar oracle for the compiled position query.
func containsScalarFold(buf []byte, sub string) bool {
	m := len(sub)
	if m == 0 {
		return false
	}
	c0 := sub[0]
	for i := 0; i <= len(buf)-m; i++ {
		if referenceLowerByte(buf[i]) != c0 {
			continue
		}
		ok := true
		for j := 1; j < m; j++ {
			if referenceLowerByte(buf[i+j]) != sub[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Deliberately independent of the multi-term compiler.
func containsAnyFold(b []byte, terms ...string) bool {
	for _, s := range terms {
		if containsScalarFold(b, s) {
			return true
		}
	}
	return false
}

func hasPrototypePollutionPath(name string) bool {
	return vecplan.FieldBinding(name)&vecplan.BindingPrototype != 0
}

func isPolymorphicTypeKeyName(name string) (bool, bool) {
	k := vecplan.FieldBinding(name)
	return k&vecplan.BindingJava != 0, k&vecplan.BindingDollar != 0
}
