package secvec

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRankInterpretationParity(t *testing.T) {
	for _, limit := range []int{0, 7, 64} {
		all := PayloadInterpretationOptions()
		for _, grid := range []bool{false, true} {
			rank := rankInterpretationOptions(grid)
			var states [2]*ragel.SyntaxState
			for i, o := range []ragel.SyntaxOptions{all, rank} {
				o.FieldGrams, o.MaxBytes = true, limit
				s, err := ragel.NewSyntaxState(o, nil)
				if err != nil {
					t.Fatal(err)
				}
				states[i] = s
			}
			for _, w := range []string{
				"plain", "hello%20world", "a+b%2520c", "a%2+", "Ymx1ZQ%3D%3D", "AAECAw==",
				`word\u0020word&amp;test`, "<a href='doc%20id'>example &amp; more</a>",
				`{"key":"value","tags":["one","two"]}`, "abc\x00\xff", strings.Repeat("a%20z%20mid%20tail", 120),
			} {
				var exported PayloadInterpretations
				var borrowed payloadReadings
				for j, s := range states {
					s.Reset()
					s.Push([]byte(w))
					s.Finish()
					for i := range exported {
						v, ok := s.FieldView(ragel.FieldEncoding(i))
						if !ok {
							t.Fatal("missing view", i)
						}
						if j == 0 {
							exported[i], ok = ProjectInterpretation(v)
							if !ok {
								t.Fatal("projection", i)
							}
							continue
						}
						borrowed[i] = v
						var got InterpretationVector
						got.project(&v)
						for z, x := range exported[i].Vector {
							if (grid || z < 352) && got[z] != x {
								t.Fatalf("limit %d grid %v lane %d feature %d", limit, grid, i, z)
							}
						}
					}
				}
				allModes, terminal := exported.Alternatives()
				var limited ragel.FieldSet
				for i := range exported {
					if (i == 0 || allModes&(1<<i) != 0) && !exported[i].Complete() {
						limited |= 1 << i
					}
				}
				if a, b, c := borrowed.selectViews(); a != allModes || b != terminal || c != limited {
					t.Fatalf("selection %v %d %d %d vs %d %d %d", grid, a, b, c, allModes, terminal, limited)
				}
			}
		}
	}
}

func TestShortSegmentByteCoverage(t *testing.T) {
	// Run every byte through each skipping state, including escaped
	// quotes and two-byte comment delimiters.
	for _, prefix := range []string{"", "/*", "//", "'''", `"abc`, "'abc\\", "```x", "<pre>"} {
		for c := 0; c < 256; c++ {
			b := append([]byte(prefix), byte(c))
			b = append(b, "0123*/\n"...)
			fence, _, _, got := fastInspectShortSegment(b)
			if fence {
				if got != 0 || got.wholeReadings(len(b)) != ragel.AllFieldEncodings {
					t.Fatal("partial inspection restricted candidates", prefix, c)
				}
				continue
			}
			want := segmentInspected
			var p ragel.FieldProfile
			for _, x := range b {
				want |= segmentByte[x]
				p.Frequency[x]++
			}
			if got != want || (got&segmentOtherComponent == 0) != componentAlphabet(&p) {
				t.Fatalf("%q: got %x want %x", b, got, want)
			}
		}
	}
	for c := 0; c < 256; c++ {
		var p ragel.FieldProfile
		p.Frequency[c]++
		if (segmentByte[c]&segmentOtherComponent == 0) != componentAlphabet(&p) {
			t.Fatal("component alphabet", c)
		}
	}
}

func TestLongSegmentByteCoverage(t *testing.T) {
	fill := strings.Repeat("a", singleSegmentFastThreshold+1)
	for _, prefix := range []string{"", "/*", "//", "'abc", "\"abc\\", "`abc", "/*x*/"} {
		for c := 0; c < 256; c++ {
			b := append([]byte(fill+prefix), byte(c))
			b = append(b, "0123*/\n"...)
			spans, info := splitSegmentsInto(b, 0, nil)
			want := segmentInspected
			for _, x := range b {
				want |= segmentByte[x]
			}
			if len(spans) != 1 || info.observed.wholeReadings(len(b)) != want.wholeReadings(len(b)) {
				t.Fatalf("prefix %q byte %d: got %x want %x", prefix, c, info.observed, want)
			}
		}
	}
	_, info := splitSegmentsInto([]byte("~~~%20\n"+fill), 0, nil)
	if info.observed != 0 {
		t.Fatal("partial fence inspection restricted candidates")
	}
}

func TestWholePayloadSelectionParity(t *testing.T) {
	body, _ := semanticFixture()
	m, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	all := rankInterpretationOptions(true)
	all.FieldGrams = true
	score := func(o ragel.SyntaxOptions, b []byte) PayloadSemanticRanking {
		t.Helper()
		s, err := ragel.NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Push(b)
		s.Finish()
		var views payloadReadings
		for i := range views {
			views[i], _ = s.FieldView(ragel.FieldEncoding(i))
		}
		var q PayloadSemanticRanking
		m.observe(&views, &q)
		return q
	}
	var observed ragel.FieldSet
	for _, text := range []string{
		"plain words", "red+blue%20sky", "A%2520B", "B%2", "+",
		"YWJjZA==", "YWJjZA%3D%3D", "%59WJjZA==", "YWJjZA=-", "YWJj",
		`red\u0020blue`, "x&amp;y", "/*&lt;*/", "//&lt;\n", "é\x00\xff",
		"~~~\nexample\n~~~", strings.Repeat("a", singleSegmentFastThreshold) + "%20",
		strings.Repeat("a", 1550) + " xx", strings.Repeat("YWJj", 400),
	} {
		b := []byte(text)
		_, info := splitSegmentsInto(b, 0, nil)
		o := info.observed.rankOptions(all, len(b))
		if o.FieldGrams != (o.FieldAlternatives != 0) || !o.FieldProfile {
			t.Fatalf("wrong observers for %q", text)
		}
		if text == "plain words" && o.FieldAlternatives != 0 {
			t.Fatal("impossible decoder on plain input")
		}
		want, got := score(all, b), score(o, b)
		if got != want || !got.Available {
			t.Fatalf("%q: got %+v want %+v", text, got, want)
		}
		observed |= got.Candidates
	}
	if observed != ragel.AllFieldEncodings {
		t.Fatalf("missing successful decoding: %b", ragel.AllFieldEncodings&^observed)
	}
}

func TestRankModelGrid(t *testing.T) {
	for _, i := range []int{0, 87, 88, 88 + 351, 88 + 352, 88 + 383, 88 + 384, 88 + 384 + 351, 88 + 384 + 352, viewRankWidth - 1} {
		m, err := DecodePayloadViewRankModel(viewSet(viewMember(uint16(i), 0)))
		want := i >= 88 && (i-88)%semanticWidth >= 352
		if err != nil || m.grid != want {
			t.Fatal(i, err)
		}
	}
}

func TestMultiSegmentRankStillExportsEveryView(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	f, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{bytes.Repeat([]byte("a"), summaryDecodeBytes+1), bytes.Repeat([]byte("example paragraph.\n\n"), 1800)} {
		var slots int
		native, err := m.DetectPayloadWithGrams(b, func(v PayloadInterpretation, g ragel.FieldGrams) {
			if int(v.Encoding) != slots%len(PayloadInterpretations{}) {
				t.Fatal("interpretation order")
			}
			slots++
		})
		if err != nil || native.Segments < 2 || slots != native.Segments*len(PayloadInterpretations{}) {
			t.Fatal("export", native.Segments, slots, err)
		}
		d, q, err := m.DetectPayloadSemanticResult(b, f)
		if err != nil || q.Available || d.Syntax != nil || d.Coverage.Segments != native.Segments || !d.Coverage.Complete || d.RiskSource != PayloadSemanticRisk || d.Alert != native.Alert || d.Review != native.Review {
			t.Fatal("segmented inference", q, err)
		}
	}
}
