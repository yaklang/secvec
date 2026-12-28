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
				capLimit := 640
				if len(norm) > 640 && (norm[0] == '/' || norm[0] == '#' || norm[0] == '<') {
					capLimit = 1500
				}
				for _, c := range norm[:min(len(norm), capLimit)] {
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
				if counts := sc.Stats.NormPrefix; counts != [4]uint16{uint16(semi), uint16(delims), uint16(spaces), uint16(high)} {
					t.Fatalf("prefix=%q size=%d got=%v want=%d,%d,%d,%d", prefix, size, counts, semi, delims, spaces, high)
				}
				e.genre(sc).decoded(&got)
				e.genre(sc).track(ragel.TrackDecoded, len(norm), semi, delims, spaces, high, high == 0 || sc.Stats.NormValidUTF8, &want)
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

// These recognizers finish in different products. A rejected prefix
// in one group must not suppress or leak a flag on the other track.
func TestMorphologyProductsAtEOF(t *testing.T) {
	e := getRulesEngine()
	f := &e.flags
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 1024}
	for _, tc := range []struct {
		flag                 ragel.FlagID
		plain, wire, invalid string
	}{
		{f.morphCleanIdent, "locale_name", "locale%5fname", "locale.name"},
		{f.morphPureInt, "123456", "1234%356", "123.5"},
		{f.morphStandardUUID, "12345678-abcd-1234-abcd-123456789012", "12345678%2dabcd-1234-abcd-123456789012", "12345678-abcd-1234-abcd-12345678901g"},
		{f.morphSingleCleanKV, "sort=title", "sort%3dtitle", "sort==title"},
		{f.morphFormKV, "id=7&lang=en", "id=7%26lang=en", "id=7&lang"},
		{f.cleanSingleSlashPath, "/reports/index", "%2freports/index", "//reports/index"},
		{f.morphCleanEmail, "team@example.invalid", "team%40example.invalid", "team@@example.invalid"},
		{f.morphCleanTimestamp, "2025-01-31t12:30:00", "2025-01-31t12%3a30:00", "2025-01-31t12530:00"},
		{f.morphApostropheProse, "don't stop", "don%27t stop", "don''t stop"},
	} {
		for _, input := range []string{tc.plain, tc.wire, tc.invalid} {
			if _, err := e.prog.ScanStream([]byte(input), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if got := sc.TrackHasFlag(ragel.TrackRaw, tc.flag); got != (input == tc.plain) {
				t.Errorf("raw %q flag %d=%v", input, tc.flag, got)
			}
			if input == tc.wire && (!sc.Stats.HasDecoded || !sc.TrackHasFlag(ragel.TrackDecoded, tc.flag)) {
				t.Errorf("missing flag %d after %q -> %q", tc.flag, input, sc.NormBytes())
			}
		}
	}
}

func TestDecodedDashHeaderBounds(t *testing.T) {
	e := getRulesEngine()
	const prefix = "note%0d%0a"
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(text string, want bool) {
			t.Helper()
			if _, err := p.ScanStream([]byte(text), 0, summaryStreamOptions(e, len(text)), sc); err != nil {
				t.Fatal(err)
			}
			got := sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, e.flags.crlfSynthHeader)
			if got != want || sc.TrackHasFlag(ragel.TrackRaw, e.flags.crlfSynthHeader) {
				t.Fatalf("field %q header signal=%t, want decoded only=%t", text, got, want)
			}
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
