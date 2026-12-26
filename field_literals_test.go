package secvec

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLiteralFactsAcrossFieldViews(t *testing.T) {
	e := getRulesEngine()
	all, err := ragel.CompileLiteralMask(fieldLiterals)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		s, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		r := rand.New(rand.NewSource(416))
		for n := 0; n < 300; n++ {
			words := []string{"sample", "Mixed Case", "component", "home.page", "plan%2ename", "蓝色"}
			if n%3 == 0 {
				words = append(words, strings.ToUpper(fieldLiterals[n%len(fieldLiterals)].Text))
			}
			if n%5 == 0 {
				words = append(words, "pr%6ftotype")
			}
			r.Shuffle(len(words), func(i, j int) { words[i], words[j] = words[j], words[i] })
			raw := []byte(strings.Join(words, " "))
			if _, err := p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, s); err != nil {
				t.Fatal(err)
			}
			for i, b := range [][]byte{raw, s.NormBytes()} {
				if len(b) == 0 {
					continue
				}
				f, ok := s.LiteralFacts(ragel.TrackKind(i))
				expect, _ := all.Matches(b)
				if !ok || f != expect {
					t.Fatalf("case %d track %d facts=%x ready=%t expected=%x", n, i, f, ok, expect)
				}
				if b := p.DecisionFlags(e.wordReject); b != e.wordReject {
					t.Fatal("fact bits can reject words")
				}
			}
		}
	}
}

func TestObjectFactsRespectTrimmedField(t *testing.T) {
	p := getRulesEngine().prog
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Some declarations end in whitespace. Compare the old isolated
	// projection with the merged word on both complete and trimmed views.
	for i, lit := range deserLiteralSpecs {
		for _, suffix := range []string{"", " detail", " \r\n"} {
			b := []byte("  " + strings.ToUpper(lit.lit) + suffix)
			if _, err = p.ScanStream(b, 0, ragel.StreamOptions{}, s); err != nil {
				t.Fatal(err)
			}
			facts := trackLiterals(s, ragel.TrackRaw, len(b))
			if !facts.known || trackLiterals(s, ragel.TrackRaw, len(b)-1).known {
				t.Fatal("invalid track size accepted")
			}
			for _, v := range [][]byte{b, trimScalar(b)} {
				m := computeBytePresenceMask(v)
				got, want := facts.objectHits(v, &m), deserScalarLiterals.matchesMasked(v, &m)
				if got != want {
					t.Fatalf("literal %d, lengths %d/%d: got %x want %x", i, len(v), len(b), got, want)
				}
			}
		}
	}
}
