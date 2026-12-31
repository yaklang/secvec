//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

func TestReferenceFieldPolicies(t *testing.T) {
	for _, tc := range []struct {
		spelling                string
		literal, escaped, space bool
	}{
		{"HtTPs://acme.example/docs/change.md", true, true, true},
		{"https://acme.example:00000/docs", true, true, true},
		{"http://acme.example:123456/", false, false, false},
		{"https://" + strings.Repeat("a", 65) + ".example/", true, true, true},
		{"https://a-.example/", true, true, true},
		{"https://acme.example./", false, false, false},
		{"https://a.internal/", false, false, false},
		{"https://a.nip.io/", false, false, false},
		{"https://a.nip.io.example/", true, true, true},
		{"https://acme.example/?name=blue%20sky", false, true, true},
		{"https://acme.example/?name=blue sky", false, false, true},
		{"https://acme.example/?q=%2", false, false, false},
		{"https://acme.example/page%20x?q=a", false, false, false},
		{"https://acme.example/page.cgi?title=main%20site", false, false, false},
		{"https://acme.example/?path=/v.cgi", true, true, true},
		{"https://acme.example?path=/v.cgi", false, false, false},
		{"https://acme.example/?path=/v.cgi&test=%20", false, true, true},
		{"https://acme.example/./help.html", false, false, false},
		{"https://acme.example/alpha..?name=a%20b", false, false, false},
	} {
		v := []byte(tc.spelling)
		m := computeBytePresenceMask(v)
		// A retained field and a detached streaming reader have different
		// lifetimes. Both must agree with the explicit policy table.
		var field referenceField
		committed := field.read(v)
		reader := destinationSyntax.Start()
		i := len(v) / 2
		reader.Feed(v[:i], false)
		reader.Feed(v[i:], true)
		detached := reader.Facts()
		project := func(f *ragel.ReferenceFacts, policy urlQueryPolicy) bool {
			pct, space, ok := publicAlphabet(len(v), &m, policy)
			return ok && projectPublicReference(f, len(v), v[len(v)-1], pct, space)
		}
		for i, want := range []bool{tc.literal, tc.escaped, tc.space} {
			a := project(committed, urlQueryPolicy(i))
			b := project(&detached, urlQueryPolicy(i))
			if a != want || b != want {
				t.Errorf("policy %d %q, got %t and %t want %t", i, v, a, b, want)
			}
		}
	}
}
