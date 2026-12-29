package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans/cookie"
)

func TestCookieWrapperOuterCoverage(t *testing.T) {
	// The separate first-word coverage test protects this vocabulary
	// against additions in the shared launcher, including path aliases.
	words := cookieplan.LaunchPrefixes()
	for _, name := range []string{"nice", "stdbuf", "flock", "make", "script", "ssh", "parallel"} {
		for _, set := range [][]string{words.Exact, words.FoldASCII} {
			for _, w := range set {
				if strings.EqualFold(strings.TrimSpace(w), name) {
					t.Fatal("revisit overlap of wrapper and outer grammar")
				}
			}
		}
	}
}
