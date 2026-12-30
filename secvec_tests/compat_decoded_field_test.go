package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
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

// These recognizers finish in different products. A rejected prefix
// in one group must not suppress or leak a flag on the other track.
func TestMorphologyProductsAtEOF(t *testing.T) {
	for _, reader := range actionInputs(t) {
		for _, tc := range []struct {
			flag                 string
			plain, wire, invalid string
		}{
			{"morph_clean_ident", "locale_name", "locale%5fname", "locale.name"},
			{"morph_pure_int", "123456", "1234%356", "123.5"},
			{"morph_standard_uuid", "12345678-abcd-1234-abcd-123456789012", "12345678%2dabcd-1234-abcd-123456789012", "12345678-abcd-1234-abcd-12345678901g"},
			{"morph_single_clean_kv", "sort=title", "sort%3dtitle", "sort==title"},
			{"morph_form_kv", "id=7&lang=en", "id=7%26lang=en", "id=7&lang"},
			{"clean_single_slash_path", "/reports/index", "%2freports/index", "//reports/index"},
			{"morph_clean_email", "team@example.invalid", "team%40example.invalid", "team@@example.invalid"},
			{"morph_clean_timestamp", "2025-01-31t12:30:00", "2025-01-31t12%3a30:00", "2025-01-31t12530:00"},
			{"morph_apostrophe_prose", "don't stop", "don%27t stop", "don''t stop"},
		} {
			for _, input := range []string{tc.plain, tc.wire, tc.invalid} {
				reader.read(t, []byte(input), func(a ragel.FlowActions) {
					if got := namedFlag(t, a, ragel.TrackRaw, tc.flag); got != (input == tc.plain) {
						t.Errorf("raw %q flag %s=%v", input, tc.flag, got)
					}
					if input == tc.wire && (!a.Statistics().HasDecoded || !namedFlag(t, a, ragel.TrackDecoded, tc.flag)) {
						t.Errorf("missing flag %s after %q", tc.flag, input)
					}
				})
			}
		}
	}
}

func TestDecodedGenreMatchesPrefix(t *testing.T) {
	p, err := (secvec.PayloadActionOptions{Morphology: true, InlineDecode: true}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := p.NewClosedActions(false)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if _, ok := secvec.DecodedGenre(ragel.FlowActions{}, nil); ok {
		t.Fatal("absent actions exposed a projection")
	}
	for _, size := range []int{32, 639, 640, 641, 1499, 1500, 1501, 2048} {
		for _, prefix := range []string{"%20", "%2F", "%3C", "%23", "%7B", "%3B"} {
			for _, sample := range []string{
				"alpha\t beta\n gamma  delta   %20%20雪",
				"function(a){var b=a.x;return b;}, %20%3B",
				"the text is a set of words. 雪山森林河川%20",
				"example%00%80%20%09%0A%20",
			} {
				raw := []byte(prefix + strings.Repeat("x", size-2) + sample)
				delivered := 0
				var expired ragel.FlowActions
				err := sc.ScanDerived(raw, func(actions ragel.FlowActions, views ragel.DerivedViews) {
					delivered++
					expired = actions
					norm := views.Normalized
					stats := actions.Statistics()
					if len(norm) != stats.NormLen {
						t.Fatalf("decoded length %d want %d", stats.NormLen, len(norm))
					}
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

					if counts := stats.NormPrefix; counts != [4]uint16{uint16(semi), uint16(delims), uint16(spaces), uint16(high)} {
						t.Fatalf("prefix=%q size=%d got=%v want=%d,%d,%d,%d", prefix, size, counts, semi, delims, spaces, high)
					}
					counts := [4]uint16{uint16(semi), uint16(delims), uint16(spaces), uint16(high)}
					got, have := secvec.DecodedGenre(actions, nil)
					want, ok := secvec.DecodedGenre(actions, &counts)
					if !ok || !have || got != want {
						t.Fatalf("genre mismatch at %s length %d sample %q", prefix, size, sample)
					}
				})
				if err != nil || delivered != 1 {
					t.Fatalf("deliveries=%d err=%v", delivered, err)
				}
				if _, ok := secvec.DecodedGenre(expired, nil); ok {
					t.Fatal("expired actions exposed genre")
				}

			}
		}
	}
}
