package secvec

import (
	"strings"
	"testing"
)

func TestEncodedLineCallRequiresBothSides(t *testing.T) {
	// Placeholder identifier only. Changes in the role of the preceding
	// name, the newline or the argument must invalidate this witness.
	const sample = "exec%20%23note%0d%0a%20%28placeholder%29"
	check := func(raw string, want bool) {
		t.Helper()
		contractBehavior(t, []byte(raw), func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			if got := (d.Source == PayloadFromBehavior); got != want {
				t.Fatalf("call binding %v, want %v for %q", got, want, raw)
			}
			if want && (!d.Alert || d.Review || !d.Evidence.Decoded || !d.Evidence.Localized ||
				d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(raw) || d.Family != ClassCodeWebShell) {
				t.Fatalf("bad attribution %+v", d.Evidence)
			}

		})
	}
	check(sample, true)
	for _, pair := range [][2]string{
		{"exec", "trim"}, {"exec", "execute"}, {"%23", "#"}, {"%23note", "note"},
		{"%0d%0a", "%0a"}, {"%0d%0a", "\r\n"}, {"placeholder", "alpha%2cbeta"},
		{"placeholder", ""}, {"%29", ""}, {"%29", "%29&more=true"},
	} {
		check(strings.Replace(sample, pair[0], pair[1], 1), false)
	}
	check("Example "+sample, false)
	check(sample, true)
}
