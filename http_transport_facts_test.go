//go:build minirehs_regions

package secvec

import (
	"math/rand"
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestCookiePercentTrackFacts(t *testing.T) {
	p := getRulesEngine().prog
	ref := regexp.MustCompile("%(?:25[[:xdigit:]]{2}|[uU][[:xdigit:]]{4})")
	var empty ragel.LiteralProjection
	if simpleEscapeSpelling(empty) {
		t.Fatal("uncommitted transport")
	}
	for _, pr := range []*ragel.Program{p, p.PureGoView()} {
		sc, e := pr.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		defer sc.Close()
		r := rand.New(rand.NewSource(704))
		for i := range 12000 {
			pieces := []string{"apple", "%25", "%u", "%4A", "%U", "%2", "50", "2A", "%7a", "%25Z0", "%2520", "%25AB", "%u0061", "%U0030", "123", "%", "a", " ", "第", "0", "-", "%3A", "+", "42", "%2B"}
			var raw []byte
			for range i%13 + 1 {
				raw = append(raw, pieces[r.Intn(len(pieces))]...)
			}
			if _, err := pr.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
				t.Fatal(err)
			}
			for j, view := range [][]byte{raw, sc.NormBytes()} {
				if len(view) == 0 {
					continue
				}
				f := sc.ProjectLiterals(ragel.TrackKind(j), len(view))
				if got, ok := f.Following(transportEscapes); !ok || (got != 0) != ref.Match(view) {
					t.Fatalf("field %d track %d width %d known %v observed %d expected %v", i, j, len(view), ok, got, ref.Match(view))
				}
				if simpleEscapeSpelling(sc.ProjectLiterals(ragel.TrackKind(j), len(view)-1)) {
					t.Fatal("foreign width")
				}
			}
		}
	}
}
