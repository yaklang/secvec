package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLeadingReferenceUsesSameDelimiter(t *testing.T) {
	_, ids := declaredPayload()
	for _, morph := range []bool{false, true} {
		reader := contractActions(t, false, ragel.StreamOptions{CollectMorphology: morph, RoleLUT: &syntaxRoleLUT, EnableInlineDecode: true, MaxDecodeBytes: 8192})
		for _, tc := range []struct {
			s         string
			tr        ragel.TrackKind
			qualified bool
		}{
			{"https://news.example/guide", ragel.TrackRaw, true},
			{"https://news.example", ragel.TrackRaw, false},
			{"https://[a?b/c]catalog.example/news", ragel.TrackRaw, false},
			{"https://[ab.test/c]/news", ragel.TrackRaw, true},
			{"https://[ab/c.test]/news", ragel.TrackRaw, false},
			{"https://docs.example/help?lang=en", ragel.TrackRaw, true},
			{"https%3a%2f%2fdocs.example%2fhelp", ragel.TrackDecoded, true},
		} {
			contractScan(t, reader, []byte(tc.s), func(a ragel.FlowActions) {
				facts := a.Results()
				if !facts.Available(tc.tr) {
					t.Fatalf("morph=%t track=%d %q unavailable", morph, tc.tr, tc.s)
				}
				if b := facts.Flag(tc.tr, ids.flags.cleanDangerRedirCandidate); b != tc.qualified {
					t.Fatalf("morph=%t track=%d %q got %t", morph, tc.tr, tc.s, b)
				}
			})
		}
	}
}

func TestNumericHostPolicies(t *testing.T) {
	for _, tt := range []struct {
		text             string
		valid, alternate bool
	}{
		{"192.0.2.1", true, false}, {"192.0.2.010", true, true},
		{"192.0.2.009", true, true}, {"192.0.2.256", false, false},
		{"09999999999999999999999999999", false, false},
		{"192.0.2.00000000000000000", false, false},
	} {
		_, extra, ok := parseFlexibleIPv4([]byte(tt.text))
		if ok != tt.valid || extra != tt.alternate {
			t.Fatal(tt, extra, ok)
		}
	}
	n := ragel.ParseIPv4Numbers([]byte("4294967296"))
	if n.Status != ragel.Overflow {
		t.Fatal(n)
	}
	if a, b := scoreHostNumbers(n); a != 0 || b != 0.92 {
		t.Fatal(a, b)
	}
}

func TestScalarHeadProjection(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want uint64
	}{
		{"hTtP/1.1", scalarVersion | scalarSlash},
		{"HtTp/", scalarVersion},
		{"eYjHost:/", scalarEncoded | scalarScheme},
		{"PhAr://", scalarScheme | scalarArchive},
		{"v//", 0},
		{"x/*", 0},
		{"x/\xff", scalarSlash},
		{"a:/", 0},
		{"a123456789012345/z", scalarSlash},
		{"a1234567890123456/z", 0},
		{"  \vNEW\t", scalarBrowser},
		{"\n\tnewbie", 0},
	} {
		if got := scalarHead([]byte(tc.s)); got != tc.want {
			t.Fatalf("%q: got %x want %x", tc.s, got, tc.want)
		}
	}
}
