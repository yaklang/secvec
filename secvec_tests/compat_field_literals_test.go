package secvec_tests

import (
	"github.com/yaklang/secvec/projector"
	"math/rand"

	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestLiteralFactsAcrossFieldViews(t *testing.T) {
	layout := secvec.InspectPayloadLiterals()
	fieldLiterals := layout.Bindings
	if len(fieldLiterals) == 0 || layout.Retained != layout.WordReject {
		t.Fatal("fact bits can reject words")
	}
	all, err := ragel.CompileLiteralMask(fieldLiterals)
	if err != nil {
		t.Fatal(err)
	}
	// The reference is a separate program with only a decoder and a
	// standalone literal automaton. Observe one byte at a time so escape
	// layers and Unicode folding use the real spelling rather than URL-only
	// decoding. It cannot read the production program's flags.
	var state uint16
	var hits uint64
	var width int
	reference := referenceDecoder(t, func(c byte) {
		next, bits, _ := all.Step(state, c)
		width++
		state, hits = next, hits|bits
	})
	for _, reader := range actionInputs(t) {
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

			state, hits, width = 0, 0, 0
			if err := reference.Scan(raw, func(a ragel.FlowActions) {
				if a.Status() != 0 || width == 0 || width != a.Statistics().NormLen {
					t.Fatalf("decoder case %d width=%d status=%d", n, width, a.Status())
				}
			}); err != nil {
				t.Fatal(err)
			}
			rawHits, _ := all.Matches(raw)
			reader.read(t, raw, func(a ragel.FlowActions) {
				if got := a.Statistics().NormLen; got != width {
					t.Fatalf("case %d normalized length %d, expected %d", n, got, width)
				}
				for i, expect := range [2]uint64{rawHits, hits} {
					size := len(raw)
					if i != 0 {
						size = width
					}
					tr := ragel.TrackKind(i)
					f, ok := projector.CompleteLiterals(a, tr, size).Bits()
					if _, foreign := projector.CompleteLiterals(a, tr, size-1).Bits(); foreign {
						t.Fatal("foreign width accepted")
					}
					if !ok || f != expect {
						t.Fatalf("case %d track %d facts=%x ready=%t expected=%x", n, i, f, ok, expect)
					}
				}
			})
		}
	}
}
