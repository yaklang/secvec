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

// Compare the actual screen grammar with an independent raw-span oracle.
// A separator hidden inside a pending key must be forgotten on assignment.
// The same mark followed by an ordinary byte is internal to a fragment.
func TestCookieFragmentRawBoundaries(t *testing.T) {
	check := func(k int, text string) {
		raw := []byte(text)
		batch := screenCookieFields.Read(raw)
		var expected []ragel.CookieEvent
		var ev ragel.CookieEvent
		for batch.Next(&ev, nil, false) {
			s := text[ev.Start:ev.End]
			later := !ev.First && ev.Equal < 0
			terminal := later && (strings.ContainsAny(s, " \t") || s == "whoami" || s == "printenv")
			compound := later && (strings.ContainsAny(s, " \t|&") ||
				strings.Contains(s, ">") && strings.Contains(s, "/") ||
				(strings.HasPrefix(s, "{") || strings.HasPrefix(s, "${")) && strings.Contains(s, ",") && strings.HasSuffix(s, "}"))
			if ev.Has(cookieTerminal) != terminal || ev.Has(cookieCompoundCue) != compound {
				t.Fatalf("case %d event %d: role or boundary mismatch", k, len(expected))
			}
			if ev.Equal >= 0 && (ev.FragmentWords != 0 || ev.FragmentFacts != 0) {
				t.Fatalf("case %d event %d: pending fragment survived '='", k, len(expected))
			}
			if ev.Equal < 0 {
				span := raw[ev.Start:ev.End]
				if len(span) <= 128 && ev.Has(cookieSimple) != shellOperation(span) ||
					len(span) <= 12 && ev.Has(cookieDelay) != delayOperation(span) {
					t.Fatalf("case %d: complete form mismatch", k)
				}
				if later && appliedOperation(span) && !compound && !ev.Has(cookieJoined) {
					t.Fatalf("case %d: legacy operation lost all cues", k)
				}
			}
			expected = append(expected, ev)
		}
		for cut := 0; cut <= len(raw); cut++ {
			r := screenCookieFields.Reader(nil)
			index := 0
			for j, chunk := range [][]byte{raw[:cut], raw[cut:]} {
				for {
					used, ok := r.Next(chunk, j == 1, false, &ev)
					chunk = chunk[used:]
					if !ok {
						if len(chunk) != 0 {
							t.Fatalf("case %d cut %d: unread suffix", k, cut)
						}
						break
					}
					if index >= len(expected) || expected[index] != ev {
						t.Fatalf("case %d cut %d event %d: streaming mismatch", k, cut, index)
					}
					index++
				}
			}
			if index != len(expected) {
				t.Fatalf("case %d cut %d: missing fragment", k, cut)
			}
		}
	}
	for i := 0; i < 256; i++ {
		octet := string([]byte{byte(i)})
		check(i, "A;Meadow"+octet+"Lake; A"+octet+"B=May; "+octet+"Hill"+octet+" \t;")
	}
	for i, s := range []string{
		"  ;  ; {早,晚} \r\n; ${red,blue}  \t; {one,two}more; tail",
		"Grass; 'a''b'; ab''; a''b; \"Blue 'bird'\"; north'west'; ;",
		" ;Map> Chart; Map\v>/Library\f; a\tb;Lake>>/Beach;name=;=trail",
		"A; ||Hill ; Lake&Brook; \t One\r\nTwo \t; A%20B;Sun+Day; ",
		"A; {\x00,} \t; S=Tea; a'bc'" + strings.Repeat("e", 60) + "; A\fB; ",
	} {
		check(256+i, s)
	}
}
