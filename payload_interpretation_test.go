package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestShortSegmentByteCoverage(t *testing.T) {
	// Run every byte through each skipping state, including escaped
	// quotes and two-byte comment delimiters.
	for _, prefix := range []string{"", "/*", "//", "'''", `"abc`, "'abc\\", "```x", "<pre>"} {
		for c := 0; c < 256; c++ {
			b := append([]byte(prefix), byte(c))
			b = append(b, "0123*/\n"...)
			short := vecplan.SectionLayout().Append(b, defaultTargetSegmentBytes, nil)
			independent := vecplan.Payload(b).Raw.Surface
			flags, ok := short.CompactFlags()
			if short.Marked != independent.Marked || ok == independent.Marked {
				t.Fatalf("marker state for prefix %q byte %x", prefix, c)
			}
			got := segmentFlags(flags)
			if ok {
				got |= segmentInspected
			}
			if independent.Marked {
				if got != 0 || CandidateReadings(short, len(b)) != ragel.AllFieldEncodings {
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
			if len(spans) != 1 || info.observed != want {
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
		layout := vecplan.SectionLayout().Append(b, defaultTargetSegmentBytes, nil)
		o := BoundReadingOptions(all, CandidateReadings(layout, len(b)))
		if o.FieldGrams != (o.FieldAlternatives != 0) || !o.FieldProfile {
			t.Errorf("wrong observers for %q: profile=%t grams=%t alternatives=%b", text, o.FieldProfile, o.FieldGrams, o.FieldAlternatives)
		}
		if text == "plain words" && o.FieldAlternatives != 0 {
			t.Error("impossible decoder on plain input")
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
