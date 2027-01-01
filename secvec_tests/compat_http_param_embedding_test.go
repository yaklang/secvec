package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestPairKeyTransitions(t *testing.T) {
	// Compare each prefix against the literal definition, independently
	// of the encoded state or the byte class table.
	check := func(name string) {
		t.Helper()

		// The packed shape and the projection-word id are wire contracts.
		const (
			nameUpper            = 1
			nameDot              = 1 << 8
			nameLower            = 1 << 16
			nameOther            = 1 << 24
			columnProjectionWord = 2
		)
		var shape uint32
		lower := make([]byte, 0, len(name))
		var suspicious, selectKey bool
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !suspicious {
				switch c {
				case ' ', '\t', '/', '%', '=', '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '\\':
					suspicious = true
				default:
					switch {
					case c >= 'a' && c <= 'z':
						shape += nameLower
					case c >= 'A' && c <= 'Z':
						shape += nameUpper
					case c == '.':
						shape += nameDot
					case c == '_' || c >= '0' && c <= '9':
						shape += nameOther
					}
					if c >= 'A' && c <= 'Z' {
						c += 'a' - 'A'
					}
					lower = append(lower, c)
					s := string(lower)
					selectKey = strings.HasSuffix(s, "select")
					suspicious = selectKey || strings.HasSuffix(s, "..") || strings.HasSuffix(s, "union")
				}
			}
			k := vecplan.FormNames().Inspect([]byte(name[:i+1]))
			if uint32(k.FirstShape) != shape || k.Contains != suspicious || vecplan.FormNames().First(k, columnProjectionWord) != selectKey {
				t.Fatalf("prefix %q, shape=%x suspicious=%v select=%v, got %+v", name[:i+1], shape, suspicious, selectKey, k)
			}
		}
	}
	for _, name := range []string{"seLEct", "UUnion", "sElSEleCt", ".abc..z", "unioNselect", "se%40lect", "xx..select", "local...test", "localSELE.CT"} {
		check(name)
	}
	for i := 0; i < 256; i++ {
		c := string([]byte{byte(i)})
		for _, before := range []string{"", ".", "Unio", "seleC", "profile"} {
			check(before + c + "select")
		}
	}
}

func TestMetadataKeyTransitions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cookie, query bool
	}{
		{"a.bc", true, true}, {"unit_selector", false, false},
		{"r.uniOn", false, false}, {"r.unio", true, true},
		{"a..b", false, false}, {"__proto__", false, false},
		{"org%40group", true, false}, {"org%40g%40h", false, false},
		{"sel%40ect", true, false}, {"org%40Select", false, false},
		{"org%40", false, false}, {"%40group", false, false},
	} {
		plan := vecplan.MetadataNames()
		accepted := func(join byte) bool {
			f, ok := plan.Identifier([]byte(tc.name), join)
			return ok && !f.Exact && !f.Contains
		}
		c, q := accepted('@'), accepted(0)
		if c != tc.cookie || q != tc.query {
			t.Errorf("key %q cookie=%t query=%t", tc.name, c, q)
		}
	}
}
