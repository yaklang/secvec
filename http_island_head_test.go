//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestIslandHeadProjection(t *testing.T) {
	for _, p := range []*ragel.Program{getRulesEngine().prog, getRulesEngine().prog.PureGoView()} {
		rs, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		w := &HTTPRegionWorkspace{engine: getRulesEngine()}
		for _, tc := range []struct {
			raw  string
			want uint8
		}{
			{" HOST ", headQualified}, {" ping6.", headQualified},
			{"\x7f/\x2a note \x2a/ ~~~ ECho", headDisplay},
			{"-- notes \r\n cmd", headCmd}, {"hostess", 0},
			{"ping60", 0}, {"cmd_id", 0}, {"prefix dig", 0},
			{"/* unfinished echo", 0}, {"null", 0},
		} {
			if err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				w.resetPostC99Cache(7)
				for n := 0; n < 2; n++ {
					if g := w.islandHeadOutput(7, ragel.TrackRaw, out); g != tc.want {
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
			w.resetPostC99Cache(7)
			if w.islandHeadOutput(7, ragel.TrackRaw, out) != 0 || w.islandHeadOutput(7, ragel.TrackDecoded, out) != headQualified {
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
