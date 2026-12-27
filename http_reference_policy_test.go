//go:build minirehs_regions

package secvec

import (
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
		var field referenceField
		for i, want := range []bool{tc.literal, tc.escaped, tc.space} {
			a := field.publicHTTP(v, &m, urlQueryPolicy(i))
			b := (*referenceField)(nil).publicHTTP(v, &m, urlQueryPolicy(i))
			if a != want || b != want {
				t.Errorf("policy %d %q, got %t and %t want %t", i, v, a, b, want)
			}
		}
	}
}
