//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

// Before policy, 94ab1ff uses the stronger of adjacent repeats and
// weighted short-period matches. Counts from the isolated 1436989 raw
// scan were identical with both backends and with decode off and on.
func TestBoundaryRepeatRatio(t *testing.T) {
	for _, row := range []struct {
		name, text         string
		adjacent, periodic int
	}{
		{"short", "tag/1.1.1", 0, 1},
		{"long", "tag/1.0.0.0", 0, 2},
		{"changed_digits", "tag/1.0.2.3", 0, 2},
		{"adjacent", "issue 220", 2, 0},
		{"fewer_adjacent", "issue 201", 1, 0},
		{"both", oldFlow(t, "spa").fields[0].value, 1, 2},
		{"shorter_header", oldFlow(t, "dashboard").fields[1].value, 1, 0},
		{"dots", "a.b.c.d", 0, 2},
		{"slashes", "a/b/c/d", 0, 2},
		{"commas", "a,b,c,d", 0, 0},
		{"digits", "01010101", 0, 0},
		{"period_three", "ab.cd.ef.gh", 0, 2},
		{"period_four", "abc.def.ghi.jkl", 0, 0},
		{"word", "october", 0, 1},
		{"plain", "daylight", 0, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := vecplan.Payload([]byte(row.text))
			p := projectionOf(t, &f, ragel.RawView, row.text)
			want := float32(max(float64(row.adjacent), 0.75*float64(row.periodic)) / float64(len(row.text)-1))
			if !p.Has(sv.DimRepeatRunRatio) || p.Vector[sv.DimRepeatRunRatio] != want {
				t.Errorf("d[14]=%g, want %g from adjacent=%d periodic=%d", p.Vector[sv.DimRepeatRunRatio], want, row.adjacent, row.periodic)
			}
		})
	}
}
