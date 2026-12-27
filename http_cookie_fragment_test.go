package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Use the original fragment reducer only as a test oracle. Check offsets and
// admission on both the standalone value and the physical header cursor.
func TestCookieFragmentProjection(t *testing.T) {
	cases := []string{
		"North; Garden; Name=April; Name=May; =Ocean; \"Trail Map\"; New\tTown; ;",
		"  ; ;Sun; 'Rain'; \"Autumn;first=; title=\"Blue; day,night; 紫色; 图书馆 ",
		"theme=light; Read%20Later; July+August; winter\vnotes; Spring\f; North & South; a|b; west>east",
		"X=one; x=two;  language: en; cap=blue; path/one; 0.25; = ;  a\x00b;  ",
	}
	for _, n := range []int{2, 3, 6, 7, 12, 13, 127, 128, 129, 511, 512, 513} {
		cases = append(cases, ";"+strings.Repeat("a", n)+";"+strings.Repeat("B", n-2)+" c\t; next=ok")
	}
	for k, text := range cases {
		for _, wire := range []bool{false, true} {
			whole := text
			if wire {
				whole = "GET /library HTTP/1.1\r\nCookie:" + text + "\r\nNext: blue\r\n\r\n"
			}
			data := []byte(whole)
			raw := data
			batch := httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
			batch.init()
			var names ragel.CookieNames
			var count int
			if wire {
				var h ragel.HTTPHead
				var start ragel.StartLine
				_, block := h.SplitStart(requestHTTPPlan, data, &start)
				cursor := batch.cookieGrammar().CookieHeaders()
				var line ragel.HeaderLine
				var control ragel.HTTPControl
				var scratch [48]byte
				h.OpenHeader(block, scratch[:], false, &line, &control, &cursor)
				if !cursor.InHeader() {
					t.Fatalf("case %d: failed to enter the compact Cookie cursor", k)
				}
				raw = block[line.Delimiter+1:]
				count, _ = consumeCookiePairs(raw, data, whole, &batch, 24, &names, &cursor)
				_, rest := h.CloseCookie(block, &line, &cursor)
				if string(rest) != "Next: blue\r\n\r\n" {
					t.Fatal("following header consumed")
				}
				raw = raw[:len(text)]
			} else {
				count, _ = extractCookiePairs(raw, data, whole, &batch, 24)
			}
			cursor := screenCookieFields.Read(raw)
			var ev ragel.CookieEvent
			i, fragments := 0, 0
			for cursor.Next(&ev, nil, false) {
				if i >= len(batch.slots) {
					t.Fatalf("case %d: missing slot %d", k, i)
				}
				want := false
				if ev.Equal <= ev.Start {
					fragments++
					span := raw[ev.Start:ev.End]
					want = !ev.First && ev.Equal < 0 && orphanOperation(span)
					got := batch.rawSlices[i]
					if len(got) != len(span) || &got[0] != &span[0] || batch.slots[i].name != "_raw" {
						t.Fatalf("case %d: fragment %d span changed", k, i)
					}
				}
				if batch.views.fields[i].terminalCommand != want {
					t.Fatalf("case %d: fragment %d role changed", k, i)
				}
				i++
			}
			if count != i || len(batch.slots) != i || batch.stats.CookieFragments != fragments || batch.current.terminalCommand {
				t.Fatalf("case %d: fragment or slot accounting changed", k)
			}
		}
	}
}

func TestCookieFragmentCompoundCues(t *testing.T) {
	// Ordinary punctuation and a complete quotation are not compound
	// operands. The mixed forms below only establish a need for more facts.
	for i, tc := range []struct {
		text        string
		cue, joined bool
	}{
		{"Oak", false, false}, {"Oak  \t", false, false}, {"Oak\tGrove", true, false},
		{"'Meadow'", false, false}, {"Mea'dow'", false, true}, {"\"Meadow\"", false, false},
		{"\"Mea\"dow", false, true}, {"A'bc'\"de\"", false, true}, {"Mead'ow", false, false},
		{"April,May", false, false}, {"{April}", false, false}, {"{April,May}  ", true, false},
		{"${April,May}", true, false}, {"{April,May", false, false}, {"north>east", false, false},
		{"oak>/grove", true, false}, {"a|b", true, false}, {"A&B", true, false},
		{"tea=Oak Grove", false, false}, {"=Oak Grove", false, false}, {"title=Mea'dow'", false, false},
	} {
		cursor := screenCookieFields.Read([]byte("; " + tc.text + "; Lake"))
		var ev ragel.CookieEvent
		if !cursor.Next(&ev, nil, false) || ev.Has(cookieCompoundCue) != tc.cue || ev.Has(cookieJoined) != tc.joined {
			t.Fatalf("case %d: compound cue mismatch", i)
		}
		if !cursor.Next(&ev, nil, false) || ev.FragmentFacts != 0 {
			t.Fatalf("case %d: cue retained across delimiter", i)
		}
	}
}
