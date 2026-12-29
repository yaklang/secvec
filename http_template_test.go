//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestPugExtensionCue(t *testing.T) {
	// The cue is a case-insensitive substring. Validation of the
	// surrounding template and the extension boundary happens later.
	for _, name := range []string{"", ".PuG", ".JaDe", "..x.PUG...asset", "....JaDe\n", ".pugx", ".Jad", ".P.u.g", "pug", "a\x00.JADE."} {
		b := []byte(name)
		check := func() {
			if got, want := hasPugExtension(b), containsAnyFold(b, ".pug", ".jade"); got != want {
				t.Fatalf("extension in %q = %t, want %t", b, got, want)
			}
		}
		check()
		for i, c := range b {
			for x := 0; x < 256; x++ {
				b[i] = byte(x)
				check()
			}
			b[i] = c
		}
	}
}
