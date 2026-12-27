package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/internal/httpplan"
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
				_, block := h.SplitStart(httpplan.Request(), data, &start)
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
			cursor := cookieplan.ScreenFields().Read(raw)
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
		cursor := cookieplan.ScreenFields().Read([]byte("; " + tc.text + "; Lake"))
		var ev ragel.CookieEvent
		if !cursor.Next(&ev, nil, false) || ev.Has(cookieplan.CompoundCue) != tc.cue || ev.Has(cookieplan.Joined) != tc.joined {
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
		batch := cookieplan.ScreenFields().Read(raw)
		var expected []ragel.CookieEvent
		var ev ragel.CookieEvent
		for batch.Next(&ev, nil, false) {
			s := text[ev.Start:ev.End]
			later := !ev.First && ev.Equal < 0
			terminal := later && (strings.ContainsAny(s, " \t") || s == "whoami" || s == "printenv")
			compound := later && (strings.ContainsAny(s, " \t|&") ||
				strings.Contains(s, ">") && strings.Contains(s, "/") ||
				(strings.HasPrefix(s, "{") || strings.HasPrefix(s, "${")) && strings.Contains(s, ",") && strings.HasSuffix(s, "}"))
			if ev.Has(cookieplan.Terminal) != terminal || ev.Has(cookieplan.CompoundCue) != compound {
				t.Fatalf("case %d event %d: role or boundary mismatch", k, len(expected))
			}
			if ev.Equal >= 0 && (ev.FragmentWords != 0 || ev.FragmentFacts != 0) {
				t.Fatalf("case %d event %d: pending fragment survived '='", k, len(expected))
			}
			if ev.Equal < 0 {
				span := raw[ev.Start:ev.End]
				if len(span) <= 128 && ev.Has(cookieplan.Simple) != fieldplan.TokenUnit(span).HasAny(fieldplan.UnitOperation) ||
					len(span) <= 12 && ev.Has(cookieplan.Delay) != delayOperation(span) {
					t.Fatalf("case %d: complete form mismatch", k)
				}
				if later && appliedOperation(span) && !compound && !ev.Has(cookieplan.Joined) {
					t.Fatalf("case %d: legacy operation lost all cues", k)
				}
			}
			expected = append(expected, ev)
		}
		for cut := 0; cut <= len(raw); cut++ {
			r := cookieplan.ScreenFields().Reader(nil)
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

// Exercise the shared argument expressions without supplying a program.
// The reference splits the first word only on SP/HTAB and trims the rest
// with the full scalar alphabet, including VT and FF.
func TestCookieFragmentOperandShapes(t *testing.T) {
	forms := fieldplan.CompileWireForms(cookieplan.FragmentCopyArgs+cookieplan.FragmentTrim, cookieplan.FragmentChangeArgs+cookieplan.FragmentTrim, cookieplan.FragmentRedirectTail)
	paths := []string{"/", "/books/a", "/tmp/", "/tmp/green", "/tmp/green/", "/tmp/a-b.C_2", "/var/tmp/blue", "/dev/shm/tea", "/tmp/茶", "/tmp/book:4", "note", ""}
	gaps := []string{"", " ", "\t", "\r", "\v", "\f", " \v\t", "\t\r\n", "\v "}
	for i, path := range paths {
		for j, gap := range gaps {
			for k, first := range append(paths, "-a", "-Abcde", "-abcdef", "-a2", "-") {
				raw := []byte(gap + first + gap + path + "\f")
				bits := forms.Classify(raw)
				// The first byte must separate the head from the operand.
				start := raw[0] == ' ' || raw[0] == '\t'
				args := trimScalar(raw)
				a, b := programWord(args)
				copyOK := start && fieldplan.TokenUnit(a).HasAny(fieldplan.UnitFile) && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitFile) && (fieldplan.TokenUnit(a).HasAny(fieldplan.UnitStage) || fieldplan.TokenUnit(b).HasAny(fieldplan.UnitStage))
				singleOK := start && fieldplan.TokenUnit(args).HasAny(fieldplan.UnitStage)
				if len(a) >= 2 && len(a) <= 6 && a[0] == '-' {
					singleOK = start && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitStage)
					for _, c := range a[1:] {
						singleOK = singleOK && isASCIIAlphaByte(c)
					}
				}
				if (bits&1 != 0) != copyOK || (bits&2 != 0) != singleOK {
					t.Fatalf("path %d gap %d first %d: operand mismatch", i, j, k)
				}
			}
			suffix := []byte(gap + ">" + gap + path + "\v")
			if (forms.Classify(suffix)&4 != 0) != fieldplan.TokenUnit(trimScalar([]byte(path))).HasAny(fieldplan.UnitStage) {
				t.Fatalf("path %d gap %d: suffix mismatch", i, j)
			}
		}
	}
}

func TestCookieFragmentContinuation(t *testing.T) {
	// Direct classification is a test-only oracle for the handoff. The
	// production cursor must commit the same whole and prefix classes.
	for k, text := range []string{
		"; Oak Meadow; Cedar\t树; Lake | River; 草地 Meadow; Oak'park'; Oak\t; =A; Oak Meadow=green",
		"; Vale\t\r\nRain; North & South; A&B Coast; \"Meadow\"; | Blue'berry'; \vApril,May\f",
		"; 文档; Cloud%20Day; /library/title; Smile\t\x00; /a/b\tWide;  \r\n; autumn; ",
	} {
		raw := []byte(text)
		cursor := cookieplan.ScreenFields().Read(raw)
		var ev ragel.CookieEvent
		for i := 0; cursor.Next(&ev, nil, false); i++ {
			var mask uint64
			if ev.Equal < 0 {
				span := raw[ev.Start:ev.End]
				mask = cookieplan.FragmentForms().Classify(span)
				bits, _ := cookieplan.FragmentForms().PrefixClasses(span)
				mask |= bits & cookieplan.Prefixes
				if ev.Has(cookieplan.Staged) != stagedMutation(span) || len(span) <= 128 && ev.Has(cookieplan.Redirect) != redirectedCommand(span) {
					t.Fatalf("case %d event %d: complete fact differed", k, i)
				}
			}
			if ev.FragmentFacts>>(cookieplan.Simple-1) != mask {
				t.Fatalf("case %d event %d: continuation differed", k, i)
			}
		}
	}
}

func TestCookieFragmentPrefixRoles(t *testing.T) {
	// Check that a suffix cannot erase a committed prefix or make a
	// partial leading word exact. These phrases confer no terminal role.
	raw := []byte("; nice afternoon; Nice afternoon; nice 早安; nicely done; PiNg 早安; pinging again; nice \t; nice meeting=June; Blue&Green notes")
	var want = [...]ragel.FactID{cookieplan.Wrapper, 0, cookieplan.Wrapper, 0, cookieplan.Ping, 0, 0, 0, 0}
	cur := cookieplan.ScreenFields().Read(raw)
	var ev ragel.CookieEvent
	for i, role := range want {
		if !cur.Next(&ev, nil, false) || ev.Has(cookieplan.Wrapper) != (role == cookieplan.Wrapper) || ev.Has(cookieplan.Ping) != (role == cookieplan.Ping) {
			t.Fatalf("event %d: wrong first-word fact", i)
		}
		if i == len(want)-1 && ev.Has(cookieplan.Launch) {
			t.Fatal("later space revived a rejected first token")
		}
		if orphanOperation(raw[ev.Start:ev.End]) {
			t.Fatalf("event %d: unexpected terminal role", i)
		}
	}
	if cur.Next(&ev, nil, false) {
		t.Fatal("extra fragment")
	}
	allocs := testing.AllocsPerRun(32, func() {
		batch := cookieplan.ScreenFields().Read(raw)
		for batch.Next(&ev, nil, false) {
		}
		r := cookieplan.ScreenFields().Reader(nil)
		for _, chunk := range [][]byte{raw[:9], raw[9:]} {
			for {
				used, ok := r.Next(chunk, false, false, &ev)
				chunk = chunk[used:]
				if !ok {
					break
				}
			}
		}
		r.Next(nil, true, false, &ev)
	})
	if allocs != 0 {
		t.Fatalf("steady-state Cookie projections allocated: %v", allocs)
	}
}
