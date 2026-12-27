package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestB64LengthFromMorphology(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(text string, want float32) {
			t.Helper()
			if _, err := p.ScanStream([]byte(text), 0, ragel.StreamOptions{CollectMorphology: true}, sc); err != nil {
				t.Fatal(err)
			}
			st := &sc.Stats
			got := (byteStatistics{stats: &sc.Stats, form: rawForm(sc.Actions(), &e.flags)}).computeB64JWTLike(len(text), st.B64Chars, st.Uppers, st.Lowers, st.Digits, st.CaseFlips, 0)
			if got != want {
				t.Fatalf("len %d, prefix %.32q: got %g, want %g", len(text), text, got, want)
			}
		}
		for _, ws := range []string{"", " ", "\r\n", "\f\v\t", morphWS, strings.Repeat("\t", 1<<16)} {
			for _, prefix := range []string{"", "BeArEr " + ws} {
				for _, tail := range []string{".", ".x"} {
					for n := 10; n <= 13; n++ {
						token := "eyJ." + strings.Repeat("x", n-4-len(tail)) + tail
						var want float32
						if n >= 12 {
							want = 1
						}
						check(ws+prefix+token+ws, want)
					}
				}
			}
		}
		check("Bearer\teyJ.abcdefg.", 0)
		check("eyJ.abc defg.", 0)
		check("Bearer eyJ.abcdefg. next", 0)
		check("Aa123456789", 0)
		check("Aa1234567890", .90)
		check("Bearer Aa1234567890", 0)
		check("Aa1234567890 ", 0)
	}
}
