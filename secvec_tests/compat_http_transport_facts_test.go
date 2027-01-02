//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"math/rand"
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"

	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestCookiePercentTrackFacts(t *testing.T) {
	var decoded []byte
	reference := referenceDecoder(t, func(b byte) { decoded = append(decoded, b) })

	ref := regexp.MustCompile("%(?:25[[:xdigit:]]{2}|[uU][[:xdigit:]]{4})")
	var empty ragel.LiteralProjection
	if projector.SimpleEscapeSpelling(empty) {
		t.Fatal("uncommitted transport")
	}
	for _, reader := range actionInputs(t) {
		r := rand.New(rand.NewSource(704))
		for i := range 12000 {
			pieces := []string{"apple", "%25", "%u", "%4A", "%U", "%2", "50", "2A", "%7a", "%25Z0", "%2520", "%25AB", "%u0061", "%U0030", "123", "%", "a", " ", "第", "0", "-", "%3A", "+", "42", "%2B"}
			var raw []byte
			for range i%13 + 1 {
				raw = append(raw, pieces[r.Intn(len(pieces))]...)
			}
			decoded = decoded[:0]
			if err := reference.Scan(raw, func(a ragel.FlowActions) {
				if a.Status() != 0 || len(decoded) != a.Statistics().NormLen {
					t.Fatalf("missing reference for field %d", i)
				}
			}); err != nil {
				t.Fatal(err)
			}
			reader.read(t, raw, func(a ragel.FlowActions) {
				if a.Statistics().NormLen != len(decoded) {
					t.Fatalf("normalized length for field %d", i)
				}

				for j, view := range [][]byte{raw, decoded} {
					if len(view) == 0 {
						continue
					}
					f := projector.CompleteLiterals(a, ragel.TrackKind(j), len(view))
					if got, ok := f.Following(vecplan.TransportEscapes()); !ok || (got != 0) != ref.Match(view) {
						t.Fatalf("field %d track %d width %d known %v observed %d expected %v", i, j, len(view), ok, got, ref.Match(view))
					}
					if projector.SimpleEscapeSpelling(projector.CompleteLiterals(a, ragel.TrackKind(j), len(view)-1)) {
						t.Fatal("foreign width")
					}
				}
			})
		}
	}
}
