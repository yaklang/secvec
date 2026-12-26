//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestIslandHeadProjection(t *testing.T) {
	for _, p := range []*ragel.Program{getRulesEngine().prog, getRulesEngine().prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		w := new(HTTPRegionWorkspace)
		w.embed.sc = sc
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
			w.resetPostC99Cache(7)
			raw := []byte(tc.raw)
			if _, err = p.ScanStream(raw, 0, ragel.StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			for n := 0; n < 2; n++ {
				if g := w.islandHead(7, &sc.Stats, raw, false); g != tc.want {
					t.Fatalf("class of %q: got %d want %d", tc.raw, g, tc.want)
				}
			}
		}
		raw := []byte("%48ost%20")
		w.resetPostC99Cache(7)
		if _, err = p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
			t.Fatal(err)
		}
		if w.islandHead(7, &sc.Stats, raw, false) != 0 || w.islandHead(7, &sc.Stats, sc.NormBytes(), true) != headQualified {
			t.Fatal("raw and decoded prefixes must remain independent")
		}
	}
}
