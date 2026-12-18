package secvec

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The prefix rules are negative proofs only. A hit must leave the original
// windowing, token boundary and decoded-view decisions to the classifier.
func TestClassicalPrefixProof(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(s string) {
			t.Helper()
			raw := []byte(s)
			if _, err := p.ScanStream(raw, 0, summaryStreamOptions(e, len(raw)), sc); err != nil {
				t.Fatal(err)
			}
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				v, m := raw, sc.Stats.RawByteMask
				if tr == ragel.TrackDecoded {
					if !sc.Stats.HasDecoded {
						continue
					}
					v, m = sc.NormBytes(), sc.Stats.NormByteMask
				}
				absent := absentClassical(sc, tr, e)
				if absent&checkBase64Encoded != 0 && findBase64DeserCandidateIdx(v) >= 0 {
					t.Fatalf("track %d lost candidate in %.48q", tr, v)
				}
				if absent&checkPercentEncoded != 0 && hasActionablePercentDirect(v) {
					t.Fatalf("track %d lost percent candidate in %.48q", tr, v)
				}
				if absent&checkAuthority != 0 && (bytes.Contains(v, []byte("://")) || containsMIMEFoldASCII(v, "%3a%2f%2f")) {
					t.Fatalf("track %d lost authority delimiter in %.48q", tr, v)
				}
				if absent&checkExpression != 0 && (hasExpressionOpener(v) || hasEncodedExpressionOpener(v)) {
					t.Fatalf("track %d lost expression opener in %.48q", tr, v)
				}
				if absent&checkStructure != 0 && bytes.IndexAny(v, `<[\`) < 0 {
					if ser, _, status := matchTextualDeserializationMaskedState(v, m, true); ser != 0 || status == serialStateConfirmedThreat {
						t.Fatalf("track %d lost structured value in %.48q", tr, v)
					}
				}
				want, hit := inspectMaskedClassical(v, m, len(v), true)
				got, ok := inspectClassicalView(v, "", m, len(v), true, absent)
				if got != want || ok != hit {
					t.Fatalf("track %d %.48q: got %+v/%t, want %+v/%t", tr, v, got, ok, want, hit)
				}
			}
		}
		for _, sample := range []string{
			"{{", "${", "#{", "%{", "{%", "%7b%7B", "%7B%25", "%23%7b", "%24%7B", "%25%7b", "%257B%257B",
			`O:4:"Demo":0:{}`, `C:+4:"Demo":0:{}`, `!!com.example.Value`, `!ruby/object:Demo`,
			`{"__proto__":{}}`, `"constructor":{"prototype":{}}`, `"$type":"demo.Type"`, `"__type":"demo.Type"`,
			`"@class":"com.example.Value"`, `"@type":"com.example.Value"`, `{"a":"runtime.InvokerTransformer"}`,
			`{"b":"functors.InstantiateFactory"}`, `[    "com.example.Value", {}]`, `<com.example.Value/>`,
			`{"\u0040type":"com.example.Value"}`, `%7B%22%40type%22%3A%22com.example.Value%22%7D`,
		} {
			check(sample)
			check(strings.Repeat("z", 1079) + " " + sample + " + test")
		}
		for _, v := range b64FixedPrefixes {
			for _, prefix := range []string{"", "   \"", "q=", " %20", "\u0060\u0060\u0060 ", "\r\n", strings.Repeat("a", 4096) + " "} {
				check(prefix + string(v) + "0123456789abcd\"")
			}
		}
		for _, prefix := range []string{"BA", "gA", "eA", "eF", "eJ", "eN"} {
			for ch := byte('0'); ch <= 'z'; ch++ {
				check(prefix + string(ch) + "0123456789abcd")
			}
		}
		for n := 0; n <= 255; n++ {
			check(fmt.Sprintf("%%%02x00000000000000", n))
			check(fmt.Sprintf("q=%%%02XwEP0123456789", n))
		}
		for _, n := range []int{159, 160, 255, 256, 1080, 4095, 4096, 4097, 8192} {
			check(strings.Repeat("z", n-1) + " %2FwEP0123456789")
			check(strings.Repeat("z", n-1) + " %253A%252f%252Fexample.invalid")
			check(strings.Repeat("z", n-1) + " H4sIabcdefghijkl")
		}
		for _, v := range []string{"%aC%Ed", "%2FwEW", "%2fwEP", "%2FwEk", "%3a%2F%2f", "://", "%253A%252F%252F", "%48%34sI", "c+d", "%", "%0", "%xz", "%25%2567", "H4sI"} {
			check("   \"" + v + "00123456789\" ")
			check(v)
		}
	}
}
