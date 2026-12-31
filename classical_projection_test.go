package secvec

import (
	"bytes"
	"fmt"
	"math/bits"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A word can still trigger a byte witness without emitting a primitive.
// Compare the shortcut with the plan it replaces, even for inputs where
// that plan would ultimately return an empty match.
func TestClassicalWordProof(t *testing.T) {
	_, ids := declaredPayload()
	for _, portable := range []bool{false, true} {
		read := contractColumn(t, portable)
		for _, tc := range []struct {
			word string
			need bool
		}{
			{"eyJ.a", false}, {"eyJ.ab", true}, {"eyJlabel", false},
			{"June.day", false}, {"catalog.id", false}, {"runtime.CloneTransformer", true},
			{"XGbabcde", true}, {"XGfabcde", false},
			{strings.Repeat("a", 23) + "GBMB", false}, {strings.Repeat("a", 24) + "GBMB", true},
			{"haltcompiler_" + strings.Repeat("a", 32768), true},
		} {
			b := []byte(tc.word)
			read(b, func(a ragel.FlowActions, _ []byte) {
				st, act := a.Statistics(), a.Results()
				m := st.RawByteMask
				absent := classicalExclusions(act, ragel.TrackRaw, &ids.flags)
				need := observedTerms(a.Literals(ragel.TrackRaw)).classical(len(b), &st.RawTrim, &m, absent, st.URLEncBytes, act, ragel.TrackRaw, &ids.flags)
				if need != tc.need {
					t.Errorf("word %.32q length %d: need=%t, want %t", b, len(b), need, tc.need)
				}
				if !need {
					hex := streamMarkerPossible(m) && act.Flag(ragel.TrackRaw, ids.flags.hexMagicLead)
					plan, fixed := classicalFacts(m, len(b), true, absent, hex)
					if plan != 0 || fixed != 0 || mayHaveRuntimeFactory(m, len(b)) {
						t.Errorf("skipped witness for %.32q: plan=%d fixed=%x", b, plan, fixed)
					}
				}
			})
		}
	}
}

// The prefix rules are negative proofs only. A hit must leave the original
// windowing, token boundary and decoded-view decisions to the classifier.
func TestClassicalPrefixProof(t *testing.T) {
	prog, ids := declaredPayload()
	// A direct lexical oracle includes every percent-encoded alphanumeric,
	// the direct binary magic bytes and the percent-escaped ViewState lead.
	percent := regexp.MustCompile("(?i)%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|00|04|1f|80|ac|ff|2fwe[pw])")
	expression := regexp.MustCompile("(?i)(?:[{][%{]|[$%#][{]|%7b%(?:7b|25)|%(?:23|24|25)%7b)")
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		reference := contractColumn(t, true)
		check := func(s string) {
			t.Helper()
			raw := []byte(s)
			a := scanTestColumn(t, p, raw, contractColumnOptions(), sc)
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				v, m := raw, sc.Stats.RawByteMask
				if tr == ragel.TrackDecoded {
					if !sc.Stats.HasDecoded {
						continue
					}
					v, m = sc.NormBytes(), sc.Stats.NormByteMask
				}
				absent := classicalExclusions(sc.Actions(), tr, &ids.flags)
				if shape, full := contractFieldEffects(p, ids, sc, tr); !full && contractFieldAbsent(ids, sc, tr, shape) != absent {
					t.Fatalf("track %d changed the witness mask in %.48q", tr, v)
				}
				if absent&checkBase64Encoded != 0 && findBase64DeserCandidateIdxWithFixed(v, 0, len(v)-12, true, allEncodedPrefixBits) >= 0 {
					t.Fatalf("track %d lost candidate in %.48q", tr, v)
				}
				if absent&checkPercentEncoded != 0 && percent.Match(v) {
					t.Fatalf("track %d lost percent candidate in %.48q", tr, v)
				}
				if absent&checkAuthority != 0 && (bytes.Contains(v, []byte("://")) || containsMIMEFoldASCII(v, "%3a%2f%2f")) {
					t.Fatalf("track %d lost authority delimiter in %.48q", tr, v)
				}
				if absent&checkExpression != 0 && expression.Match(v) {
					t.Fatalf("track %d lost expression opener in %.48q", tr, v)
				}
				if absent&checkMarkupAuth != 0 {
					for _, anchor := range []string{"xi:include", "<esi:include", "<xsl:", "<!--#", "eyj", "*)(", ")(|(", ")(&("} {
						if containsMIMEFoldASCII(v, anchor) {
							t.Fatalf("track %d lost markup or authentication anchor %q", tr, anchor)
						}
					}
				}
				if absent&checkStructure != 0 {
					flags, chain, state := matchTextualDeserializationMaskedState(v, m, true)
					if f, c, st := (*octetTrack)(nil).matchTextualTrack(v, m, true, false); f != flags || c != chain || st != state {
						t.Fatalf("track %d changed structure in %.48q: got %d/%q/%d, want %d/%q/%d", tr, v, f, c, st, flags, chain, state)
					}
					if bytes.IndexAny(v, `<[\`) < 0 && (flags != 0 || state == serialStateConfirmedThreat) {
						t.Fatalf("track %d lost structured value in %.48q", tr, v)
					}
				}
				// Compare the independently delimited spelling with the
				// production column. In the reference the lexical mask is
				// not allowed to suppress any consumer.
				var want classicalInspectMatch
				var hit bool
				reference(v, func(one ragel.FlowActions, _ []byte) {
					want, hit = contractWitness(t, one, ragel.TrackRaw, witnessTerms{source: one.Literals(ragel.TrackRaw)})
				})
				got, ok := contractWitness(t, a, tr, observedTerms(a.Literals(tr)))
				if got != want || ok != hit {
					t.Fatalf("track %d %.48q: got %+v/%t, want %+v/%t", tr, v, got, ok, want, hit)
				}
			}
		}
		// Raw and normalized anchors can disagree. Reuse the scratch
		// across both hits and unordered sets of the same characters.
		for _, anchor := range []string{"xi:INCLUDE", "<Esi:Include", "<xSl:", "<!--#", "eyJ", "*)(", ")(|(", ")(&("} {
			check("demo " + anchor)
			check(strings.Repeat("a", 30) + fmt.Sprintf("%%%02X", anchor[0]) + anchor[1:] + " ref")
			check(strings.Repeat("x", 127) + anchor + " example")
			check("June.day <p title='x:y'> note (a = b) & (c = d) </p>")
			if classicalExclusions(sc.Actions(), ragel.TrackRaw, &ids.flags)&checkMarkupAuth == 0 {
				t.Fatal("reused lane kept a stale markup anchor")
			}
		}
		for _, sample := range []string{
			`<bean class="com.example.Book"/>`, `<com.example.Book><!-- --></com.example.Book>`,
			`[ "com.example.Book", {"item_price":25} ]`, `[{"title":"blue books","in_stock":true}]`,
			`{\"@type\":\"com.example.Book\"}`, `{\"__proto__\":{}}`, `[{"\u0024type":"com.example.Book"}]`,
			`{\u0022@class\u0022:\u0022com.example.Book\u0022}`, `%5B%5C%22com.example.Book%5C%22%2C%7B%7D%5D`,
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
		// The object marker must start outside an ASCII word. Underscores
		// and high bytes are boundaries. A decoded marker has its own
		// preceding byte and length even on a reused lane.
		for _, tt := range []struct {
			text         string
			raw, decoded bool
		}{
			{`O:4:"Demo":0:{}`, true, false},
			{`_c:+4:"Demo":0:{}`, true, false},
			{"界o:04:\"Demo\":0:{}", true, false},
			{`info:4:"Demo":0:{}`, false, false},
			{`9C:+4:"Demo":0:{}`, false, false},
			{"c:drive", false, false},
			{"O:", false, false},
			{`O:%34:"Demo":0:{}`, false, true},
			{`%2EC%3A%2B4%3A%22Demo%22%3A0%3A%7B%7D`, false, true},
			{`info%3A4%3A%22Demo%22%3A0%3A%7B%7D`, false, false},
		} {
			check(tt.text)
			raw := sc.TrackHasFlag(ragel.TrackRaw, ids.flags.classicalObject)
			dec := sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, ids.flags.classicalObject)
			if raw != tt.raw || dec != tt.decoded {
				t.Fatalf("PHP object prefix %q raw=%v decoded=%v", tt.text, raw, dec)
			}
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

// Offline reference for checking the compiled effect masks independently.
// The word mask distinguishes simple tokens from fields that need
// the text checks. A grammar score or a chain always needs the full
// projection, independent of the flag result.
func contractFieldEffects(p *ragel.Program, ids *embedRulesSpec, sc *ragel.Scratch, tr ragel.TrackKind) (shape, full bool) {
	if sc.ZeroDecisionEffects() {
		return false, false
	}
	n := p.NumChains()
	reject, slots := p.DecisionFlags(wordRejectFlags(&ids.flags)), wordSlotMask(&ids.slots)
	shape, hasSlot, chains := sc.TrackEffects(tr, &reject, &slots)
	if hasSlot {
		return false, true
	}
	if n <= 64 {
		return shape, bits.OnesCount64(chains) != 0
	}
	a := sc.Actions()
	return shape, hasAnyChainActivity(&a, n, tr == ragel.TrackDecoded, false)
}

// When fieldEffects found neither a shape nor a full projection, the
// only classical flag allowed by wordRejectFlags is classicalMarkup.
func contractFieldAbsent(ids *embedRulesSpec, sc *ragel.Scratch, tr ragel.TrackKind, shape bool) classicalPlan {
	if sc.ZeroDecisionEffects() {
		return checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth
	}
	if shape {
		return classicalExclusions(sc.Actions(), tr, &ids.flags)
	}
	const absent = checkEncoded | checkExpression | checkAuthority | checkStructure
	if sc.TrackHasFlag(tr, ids.flags.classicalMarkup) {
		return absent
	}
	return absent | checkMarkupAuth
}
