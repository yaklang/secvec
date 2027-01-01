//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
)

func FuzzRepeatedObjectBoundary(f *testing.F) {
	for _, s := range []string{"", "%", "%25", "%253D", "%252B", "%257B%2522x%2522%257D", "%2526&more", "%253B;more"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, sep := range []byte{'&', ';'} {
			first, _, _ := strings.Cut(text, string(sep))
			n, plus, hint := fieldplan.ObjectAssignments().Scan([]byte(text), sep, true)
			_, _, isolated := fieldplan.ObjectAssignments().Scan([]byte(first), sep, true)
			if n != len(first) || plus != strings.Contains(first, "+") || hint != isolated || hint && (plus || n > fieldplan.MaxArgumentBytes) {
				t.Fatalf("cross-field boundary for %q", first)
			}
		}
	})
}
