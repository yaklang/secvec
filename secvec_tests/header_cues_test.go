package secvec_tests

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestBrowserHeaderCueRoles(t *testing.T) {
	check := func(s string) {
		client := strings.ContainsAny(s, "'\"${}<>;|\x60%\\")
		nav := strings.ContainsAny(s, "'\"<>\\@")
		folded := []byte(s)
		for i, c := range folded {
			if c >= 'A' && c <= 'Z' {
				folded[i] += 32
			}
		}
		for _, w := range []string{"evil.", "attacker.", "interact.sh", "oast."} {
			nav = nav || strings.Contains(string(folded), w)
		}
		f := vecplan.ReadHeaderCues(s)
		if f.Client() != client || f.Navigation() != nav {
			t.Fatalf("roles for %q: client %v/%v navigation %v/%v", s, f.Client(), client, f.Navigation(), nav)
		}
	}
	for i := 0; i <= 255; i++ {
		check(string([]byte{'a', byte(i), 'b'}))
	}
	for _, s := range []string{"", "alpha", "EVIL.", "a.tTaCkeR.", "ATTACKER.", "InterACT.SH", "oAST.", "%a@b", "@only", "contested\x00"} {
		check(s)
	}
	r := rand.New(rand.NewSource(6904))
	var x [144]byte
	for i := 0; i < 4096; i++ {
		n := i % len(x)
		r.Read(x[:n])
		check(string(x[:n]))
	}
}
