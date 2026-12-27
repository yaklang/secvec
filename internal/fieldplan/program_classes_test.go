package fieldplan

import (
	"strings"
	"testing"
)

func TestProgramSpelling(t *testing.T) {
	for _, g := range programGroups {
		for _, word := range strings.Fields(g.Names) {
			for _, prefix := range []string{"", "/bin/", "/usr/bin/"} {
				w := prefix + word
				verify := func(input string, want string) {
					t.Helper()
					if got := ProgramClass([]byte(input)); got != want {
						t.Fatalf("word %q got %q, want %q", input, got, want)
					}
				}
				verify(w, g.Role)
				if g.Fold {
					verify(prefix+strings.ToUpper(word), g.Role)
				}
				for _, tail := range []string{"1", "12", "123", "1.02", "000.1.002", "9.9.9"} {
					want := ""
					if g.Version {
						want = g.Role
					}
					verify(w+tail, want)
				}
				for _, tail := range []string{".", "0.", "1..2", "1.2.3.0", "0000", "1.2.0000", "x.1", "_", "\x80", "\x00"} {
					verify(w+tail, "")
				}
				verify("/"+w, "")
			}
		}
	}
	long := []byte(strings.Repeat("q", 100))
	if n := testing.AllocsPerRun(100, func() {
		if ProgramClass(long) != "" {
			panic("unknown name matched")
		}
	}); n != 0 {
		t.Fatalf("spelling allocated %.0f objects", n)
	}
}
