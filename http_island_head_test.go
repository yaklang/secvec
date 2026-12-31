//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestIslandHeadProjection(t *testing.T) {
	base, err := compiledFieldObservations()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ragel.Program{base, base.PureGoView()} {
		rs, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		head := func(tr ragel.TrackKind, o ragel.RegionOutput) uint8 {
			t.Helper()
			bits, ok := fieldHeadBits(o.Literals(tr))
			if o.Index() != 7 || !ok {
				t.Fatalf("missing field head on %v", tr)
			}
			return bits
		}
		for _, tc := range []struct {
			raw  string
			want uint8
		}{
			{" HOST ", qualifiedPrefix}, {" ping6.", qualifiedPrefix},
			{"\x7f/\x2a note \x2a/ ~~~ ECho", displayPrefix},
			{"-- notes \r\n cmd", commandPrefix}, {"hostess", 0},
			{"ping60", 0}, {"cmd_id", 0}, {"prefix dig", 0},
			{"/* unfinished echo", 0}, {"null", 0},
		} {
			if err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {

				for n := 0; n < 2; n++ {
					if g := head(ragel.TrackRaw, out); g != tc.want {
						t.Fatalf("class of %q: got %d want %d", tc.raw, g, tc.want)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			if _, err = rs.Push(7, []byte(tc.raw)); err != nil {
				t.Fatal(err)
			}
			if _, err = rs.Finish(); err != nil {
				t.Fatal(err)
			}
		}
		raw := []byte("%48ost%20")
		if err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {

			if head(ragel.TrackRaw, out) != 0 || head(ragel.TrackDecoded, out) != qualifiedPrefix {
				t.Fatal("raw and decoded prefixes must remain independent")
			}
		}); err != nil {
			t.Fatal(err)
		}
		if _, err = rs.Push(7, raw); err != nil {
			t.Fatal(err)
		}
		if _, err = rs.Finish(); err != nil {
			t.Fatal(err)
		}
	}
}
