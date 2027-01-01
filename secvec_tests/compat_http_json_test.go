//go:build minirehs_regions

package secvec_tests

import (
	"bytes"

	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"

	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func TestJSONASCIIWordBoundary(t *testing.T) {
	// The next byte can absorb a borrow from any of the three
	// subtractions. Only the first exceptional byte ends the prefix.
	for pos := 0; pos < 24; pos++ {
		for v := 0; v <= 255; v++ {
			b := []byte("01234567890123456789012345678901")
			b[pos], b[pos+1], b[pos+2], b[pos+3] = byte(v), ' ', '#', ']'
			want := len(b)
			if v < ' ' || v >= 128 || v == '"' || v == '\\' {
				want = pos
			}
			if got := ragel.JSONASCIIEnd(b); got != want {
				t.Fatalf("byte %02x at %d stopped at %d, want %d", v, pos, got, want)
			}
		}
	}
}

func TestJSONBoundaryPlanPreservesGrammar(t *testing.T) {
	for n := 0; n < 32; n++ {
		for _, tail := range []string{
			"\"", "\" : \"another string\"", "..\\\"line\\n\"", "\\\\\"",
			"\\u00f4\\u4E00\"", "🌏\"", "a\x00z\"", "\xff\"", "\\u25", "\\",
			"\\k\\t\"", "unterminated", "{\"nested\":1}", "[1,2]",
		} {
			wire := []byte("xx\"" + strings.Repeat("a", n) + tail)

			a := plans.ReadJSONValue(wire, 2, true)
			view, end := wire[a.Start:a.End], a.Next
			b := plans.ReadJSONValue(wire, 2, false)
			want, stop := wire[b.Start:b.End], b.Next
			if a.Observed&vecplan.SegmentInspected != 0 && a.Observed != b.Observed {
				t.Fatalf("partial alphabet marked complete for %q", wire)
			}
			a.Observed, b.Observed = 0, 0
			if end != stop || !bytes.Equal(view, want) || a != b {
				t.Fatalf("changed grammar on %q at %d / %d, %+v vs %+v", wire, end, stop, a, b)
			}
		}
	}
}
