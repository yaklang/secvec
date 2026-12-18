package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDecodedGenreMatchesPrefix(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 8192}
	for _, size := range []int{32, 639, 640, 641, 1499, 1500, 1501, 2048} {
		for _, prefix := range []string{"%20", "%2F", "%3C", "%23", "%7B", "%3B"} {
			for _, sample := range []string{
				"alpha\t beta\n gamma  delta   %20%20雪",
				"function(a){var b=a.x;return b;}, %20%3B",
				"the text is a set of words. 雪山森林河川%20",
				"example%00%80%20%09%0A%20",
			} {
				raw := []byte(prefix + strings.Repeat("x", size-2) + sample)
				if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				norm := sc.NormBytes()
				if len(norm) == 0 {
					t.Fatalf("no decoded track for %s", prefix)
				}
				var semi, delims, spaces, high int
				for _, c := range norm[:min(len(norm), genreCapLimit(norm))] {
					switch c {
					case ';':
						semi++
						delims++
					case ',', '{':
						delims++
					case ' ':
						spaces++
					default:
						if c >= 128 {
							high++
						}
					}
				}
				var got, want segmentSummary
				evalDecodedGenre(e, sc, norm, &got)
				evalTrackGenre(e, sc, ragel.TrackDecoded, norm, semi, delims, spaces, high, high == 0 || sc.Stats.NormValidUTF8, &want)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("genre mismatch at %s length %d sample %q", prefix, size, sample)
				}
			}
		}
	}
}

func TestPercentLayerGhostParity(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, limit := range []int{8, 8192} {
		opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: limit}
		for b := 0; b < 256; b++ {
			for _, format := range []string{"u%%20abc%%%02X%%2Fnotes", "u%%25%02X%%2580", "u%%u01%02X%%20abc", "u%%20\\u01%02X%%20", "u%%20&#3%02d;", "u%%20%%%02X%%80"} {
				raw := []byte(fmt.Sprintf(format, b))
				if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				got, ok := inspectGhostBitsWithStats(raw, false, true, &sc.Stats)
				want, has := inspectGhostBitsMasked(raw, false, true, sc.Stats.RawByteMask, len(raw))
				if got != want || ok != has {
					t.Fatalf("limit %d input %q: statistics changed the witness", limit, raw)
				}
			}
		}
	}
}
