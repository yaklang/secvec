package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDecodedDashHeaderBounds(t *testing.T) {
	const prefix = "note%0d%0a"
	for _, inputCase := range actionInputs(t) {
		check := func(text string, want bool) {
			t.Helper()
			inputCase.read(t, []byte(text), func(a ragel.FlowActions) {
				got := a.Statistics().HasDecoded && namedFlag(t, a, ragel.TrackDecoded, "crlf_synth_header")
				if got != want || namedFlag(t, a, ragel.TrackRaw, "crlf_synth_header") {
					t.Fatalf("field %q header signal=%t, want decoded only=%t", text, got, want)
				}
			})
		}
		for _, n := range []int{3, 4, 5, 28, 29, 30, 31, 255} {
			for _, pos := range []int{1, n / 2, n - 1} {
				name := []byte(strings.Repeat("A", n))
				name[pos] = '-'
				check(prefix+string(name)+"%3a blue", n >= 4 && n < 30)
			}
		}
		for _, s := range []string{"%0aAb-9:", "%0dX-y1:", "%0aAbc-%0aA-12:", prefix + "SeRvEr:"} {
			check(s, true)
		}
		for _, s := range []string{"ab-9%3a", "\nX-id:", prefix + "abcd:", prefix + " ab-9:", prefix + "1a-x:", prefix + "Ab-9", prefix + "Ab-9%0aab:", prefix + "ab%0a-9:", prefix + "a--:"} {
			check(s, false)
		}
	}
}
