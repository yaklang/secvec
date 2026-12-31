package secvec

import (
	"bytes"
	"encoding/base64"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
	"math/bits"
	"strings"
	"testing"
)

func TestTextUnescapeWitness(t *testing.T) {
	for _, tc := range []struct {
		src                 string
		hexOnly, withQuotes bool
	}{
		{`abc\`, false, false},
		{`\\"\\u0041`, false, false},
		{`\\\"`, false, true},
		{`\"\\x`, false, true},
		{`\"\X`, true, true}, // The later view checks whether the escape is complete.
		{`\\\U0041`, true, true},
		{`\?\u`, true, true},
	} {
		if needsTextUnescape([]byte(tc.src), false) != tc.hexOnly ||
			needsTextUnescape([]byte(tc.src), true) != tc.withQuotes {
			t.Errorf("incorrect escape decision for %q", tc.src)
		}
	}
}

func TestSerializedDecodeQuartetBounds(t *testing.T) {
	for _, n := range []int{4089, 4095, 4096, 4097, 4098, 4099, 8192} {
		data := make([]byte, n)
		copy(data, []byte{0xac, 0xed, 0, 5, 0x70})
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
			b := []byte(enc.EncodeToString(data))
			flags, _, threat := peelCleanBase64Deser(b)
			if flags&SerializedJavaNative == 0 || threat {
				t.Fatalf("size %d: flags %v, threat %v", n, flags, threat)
			}
		}
	}
}

func TestSerializedDataIsNotAnInstruction(t *testing.T) {
	// Framed strings can contain arbitrary bytes and names of libraries.
	for _, b := range [][]byte{
		{0x80, 4, 'C', 4, 0x93, 'R', '.', '!', '.'},
		append([]byte{4, 8, '{', 6, '"', 16}, []byte("Rack::Store")...),
	} {
		flags, _, state := matchUncompressedBinaryDeserState(b)
		threat := state == serialStateConfirmedThreat
		if flags == 0 || threat {
			t.Fatalf("expected format evidence only, got %v %v", flags, threat)
		}
	}
}

func TestJOSEBindsTopLevelFields(t *testing.T) {
	for _, h := range []string{
		`{"alg":"RS256","typ":"none"}`,
		`{"alg":"RS256","notes":{"alg":"none"}}`,
		`{"alg":"RS256","jku":"ref","info":"https://keys.example.test/"}`,
	} {
		token := base64.RawURLEncoding.EncodeToString([]byte(h)) + ".e30A."
		if chain, ok := inspectJWTHdrTamperCold([]byte(token)); ok || chain != "" {
			t.Errorf("unbound evidence %s", chain)
		}
	}
}

func TestClassicalPlanParity(t *testing.T) {
	inputs := [][]byte{
		[]byte("plain note"), []byte("x=red+blue%20sky"), []byte("https://www.example.test/"),
		[]byte("localhost:8080"), []byte(`{"name":"Elena","note":"a:b"}`),
		[]byte("runtime.InvokerTransformer"), []byte("!!example.Data"),
		[]byte(`["org.example.Record",{}]`), []byte(`{"@type":"org.example.Record"}`),
		[]byte(`"constructor" "prototype"`), []byte(`{"note":"Example"}`),
		[]byte(`{"object":{"$type":"org.example.Record"}}`), []byte(`<org.example.Record/>`),
		[]byte{0x80, 4, '}', 0x94, '(', '.'}, []byte{4, 8, '{', 6, '0', '0'},
		[]byte("a=alpha&b=" + strings.Repeat("abc", 8000)),
	}
	// The encoded stream version can be spaced between byte pairs.
	// Exercise the bounded view at its last complete and first clipped
	// offsets, alongside identifiers containing only the same alphabet.
	for _, prefix := range []string{"AcEd0005", "AC ED 00 05", "ac\ted\t00\t05", "decaf500", "decaf0005"} {
		for _, end := range []int{len(prefix), 127, 1024, 1025} {
			inputs = append(inputs, []byte(strings.Repeat("-", end-len(prefix))+prefix))
		}
	}
	for _, prefix := range b64FixedPrefixes {
		inputs = append(inputs, append(bytes.Clone(prefix), bytes.Repeat([]byte{'A'}, 80)...))
	}
	read, ref := contractColumn(t, false), contractColumn(t, true)
	for i, b := range inputs {
		var mask [4]uint64
		for _, c := range b {
			mask[c>>6] |= uint64(1) << (c & 63)
		}
		var got, want classicalInspectMatch
		var ok, found bool
		read(b, func(a ragel.FlowActions, _ []byte) {
			if a.Statistics().RawByteMask != mask {
				t.Fatalf("lane %d, changed spelling", i)
			}
			got, ok = contractWitness(t, a, ragel.TrackRaw, observedTerms(a.Literals(ragel.TrackRaw)))
		})
		ref(b, func(a ragel.FlowActions, _ []byte) {
			want, found = contractWitness(t, a, ragel.TrackRaw, witnessTerms{source: a.Literals(ragel.TrackRaw)})
		})
		if ok != found || got != want {
			t.Errorf("lane %d: got %+v, want %+v", i, got, want)
		}
	}
}

func TestGhostCommandRequiresChangedEvidence(t *testing.T) {
	r := contractActions(t, false, contractColumnOptions())
	facts := func(reader *ragel.ClosedActions, b []byte) (n ragel.NarrowingFacts) {
		t.Helper()
		contractScan(t, reader, b, func(a ragel.FlowActions) { n = a.Statistics().Narrowing })
		return
	}
	for _, note := range []string{"curl manual & notes Į", "curl%20manual & notes Į", "curl manual & notes %ĳ1"} {
		if m, ok := evaluateGhostNarrowing(facts(r, []byte(note)), false, false); ok && m.chain == "ghostbits_cmdi" {
			t.Fatal("unrelated Unicode attributed to command evidence")
		}
	}
	// Check coordinates across a 64-bit boundary and after a folded byte.
	var wire strings.Builder
	for i, c := range []byte(strings.Repeat(" ", 62) + "%31curl notes & help") {
		if i == 63 || i == 66 {
			wire.WriteRune(rune(c) + 256)
		} else {
			wire.WriteByte(c)
		}
	}
	input := []byte(wire.String())
	// A second declaration binds each post-fold symbol to its position.
	// The two changed letters are unique in this fixture. Matching the
	// entire window separately also detects an inserted or dropped byte.
	want := strings.Repeat(" ", 62) + "1curl notes & help"
	terms := make([]ragel.LiteralBit, 0, len(want)+1)
	for j := range want {
		terms = append(terms, ragel.LiteralBit{Bit: j, Text: want[j : j+1]})
	}
	terms = append(terms, ragel.LiteralBit{Bit: len(want), Text: want})
	opts := contractColumnOptions()
	var err error
	opts.NarrowingMask, err = ragel.CompileLiteralMask(terms)
	if err != nil {
		t.Fatal(err)
	}
	probe := facts(contractActions(t, false, opts), input)
	mask := probe.ChangedMask
	full := uint64(1) << (len(want) - 64)
	if !probe.HexFolded || probe.Count != 2 || probe.Mask[1]&full == 0 || mask[0] != 1<<62 || mask[1] != 1|full {
		t.Fatalf("lost folded command coordinates %x, changed=%x count=%d folded=%v", probe.Mask, mask, probe.Count, probe.HexFolded)
	}
	nf := facts(r, input)
	if m, ok := evaluateGhostNarrowing(nf, false, false); !ok || !nf.HexFolded || m.chain != "ghostbits_cmdi" {
		t.Fatalf("missing command proof %q, changed=%x", m.chain, nf.ChangedMask)
	}
}

// The two-byte prefilter may collide. It must still validate every
// remaining byte, respect token boundaries and accept the last legal start.
func TestClassicalPrefixBoundaries(t *testing.T) {
	candidate := func(b []byte) int {
		return findBase64DeserCandidateIdxWithFixed(b, 0, len(b)-12, true, allEncodedPrefixBits)
	}
	for _, p := range b64FixedPrefixes {
		token := append(bytes.Clone(p), bytes.Repeat([]byte{'x'}, max(0, 12-len(p)))...)
		for _, n := range []int{0, 1, 63, 64, 65, 4097} {
			b := append(bytes.Repeat([]byte{' '}, n), token...)
			if got := candidate(b); got != n {
				t.Fatalf("offset %d got %d", n, got)
			}
			if candidate(b[:len(b)-1]) != -1 {
				t.Fatal("short candidate accepted")
			}
			b[n+1] ^= 64
			if candidate(b) != -1 {
				t.Fatal("prefix bitmap collision accepted")
			}
		}
		if candidate(append([]byte("a"), token...)) != -1 {
			t.Fatal("matched inside a token")
		}
	}
}

func TestClassicalExpressionOpenerParity(t *testing.T) {
	// Keep the former independent searches as a reference, including
	// partial triplets, mixed-case hex and unaligned views.
	var groups [2][]string
	for _, word := range buildProjectionDocumentTerms()[bits.TrailingZeros64(projectionExprOpen)] {
		i := 0
		if len(word) > 2 {
			i = 1
		}
		groups[i] = append(groups[i], word)
	}
	opener, err := ragel.CompileLiteralGroups(groups[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 1, 15, 31, 64, 2047} {
		padding := strings.Repeat("x", offset)
		for _, token := range []string{
			"{{", "{%", "${", "%{", "#{", "{", "}{", "{}{}",
			"%7b%7b", "%7B%7b", "%7b%25", "%24%7B", "%25%7b", "%23%7B",
			"%7B%27", "77b%25", "%2%7b", "%2f%7B", "%77%7b", "%7b%%23%7B", "\xff%7b\x00%7b",
		} {
			for n := 0; n <= len(token); n++ {
				b := []byte(padding + token[:n])
				literal := bytes.Contains(b, []byte("{{")) || bytes.Contains(b, []byte("{%")) ||
					bytes.Contains(b, []byte("${")) || bytes.Contains(b, []byte("%{")) || bytes.Contains(b, []byte("#{"))
				encoded := containsAnyFold(b, "%7b%7b", "%7b%25", "%24%7b", "%25%7b", "%23%7b")
				hits, _ := opener.Matches(b)
				union, _ := projectionDocumentTerms.Matches(b)
				if (hits&1 != 0) != literal || (hits&2 != 0) != encoded || (union&projectionExprOpen != 0) != (literal || encoded) {
					t.Fatalf("offset %d, token %q: want literal=%v encoded=%v", offset, token[:n], literal, encoded)
				}
			}
		}
	}
}

// No flagged prefix is required for a qualified reference. Its spelling,
// including mixed case and whitespace, must still reach the full verifier.
func TestClassicalFieldQualifiedName(t *testing.T) {
	read, ref := contractColumn(t, false), contractColumn(t, true)
	for _, prefix := range []string{"Runtime.", "org.apache.commons.collections.functors.", "ORG.APACHE.COMMONS.COLLECTIONS4.FUNCTORS."} {
		for _, class := range []string{"CloneTransformer", "InvokerTransformer", "InstantiateFactory", "PrototypeCloneFactory", "PrototypeSerializationFactory"} {
			name := prefix + class
			for _, v := range []string{name, " \t" + name + "\n", strings.ToUpper(name), name + strings.Repeat(" ", 128-len(name)), name + "Archive", "catalog." + name} {
				raw := []byte(v)
				var mask [4]uint64
				for _, b := range raw {
					mask[b>>6] |= 1 << (b & 63)
				}
				var got, want classicalInspectMatch
				var hit, ok bool
				expected := strings.EqualFold(strings.Trim(v, " \r\t\n"), name)
				read(raw, func(a ragel.FlowActions, _ []byte) {
					src := a.Literals(ragel.TrackRaw)
					classes, known := src.Classes(vecplan.RuntimeReference())
					if !known || (classes != 0) != expected || a.Statistics().RawByteMask != mask {
						t.Fatalf("unverified qualified name %q: classes=%x known=%v", v, classes, known)
					}
					got, hit = contractWitness(t, a, ragel.TrackRaw, observedTerms(src))
				})
				ref(raw, func(a ragel.FlowActions, _ []byte) {
					want, ok = contractWitness(t, a, ragel.TrackRaw, witnessTerms{source: a.Literals(ragel.TrackRaw)})
				})
				if got != want || hit != ok || hit != expected {
					t.Fatalf("qualified value %q changed under the field prefilter", v)
				}
			}
		}
	}
}

func TestEmbeddedSerializationTextBoundaries(t *testing.T) {
	for _, s := range []string{
		"收件地址，\nPost cards输入区。",
		"Weekly report，\nPost code: Boston\n请输入详细地址。",
		"填写收件人地址，\nPlease enter postal code and confirm: 输入地址。",
		"Monthly catalogue\nCategory\nProduct\nbrochures.",
		"Menu\ncoffee\ntea\norders on the next page.",
	} {
		if flags, chain, st := matchEmbeddedBinaryOrPickleState([]byte(s)); st == serialStateConfirmedThreat || flags&SerializedPythonPickle != 0 {
			t.Errorf("ordinary text classified as serialized code: %q flags=%v chain=%q state=%v", s, flags, chain, st)
		}
	}
}

func TestMixedProtocolValueRetainsItsFormat(t *testing.T) {
	// A benign datetime value uses a text GLOBAL and a binary argument.
	value := []byte("cdatetime\ndate\nU\x04\x07\xe8\x0c\x18\x85R.")
	for _, b := range [][]byte{value, append([]byte{0x80, 2}, value...)} {
		flags, chain, st := matchUncompressedBinaryDeserState(b)
		if flags != SerializedPythonPickle || chain != "" || st != serialStateVerifiedBenign {
			t.Fatalf("value lost its serialization evidence: %v %q %v", flags, chain, st)
		}
	}
}

// Independent scalar oracle for the compiled position query.
func containsScalarFold(buf []byte, sub string) bool {
	m := len(sub)
	if m == 0 {
		return false
	}
	c0 := sub[0]
	for i := 0; i <= len(buf)-m; i++ {
		if toLowerASCII(buf[i]) != c0 {
			continue
		}
		ok := true
		for j := 1; j < m; j++ {
			if toLowerASCII(buf[i+j]) != sub[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Deliberately independent of the multi-term compiler.
func containsAnyFold(b []byte, terms ...string) bool {
	for _, s := range terms {
		if containsScalarFold(b, s) {
			return true
		}
	}
	return false
}
