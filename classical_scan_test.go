package secvec

import (
	"bytes"
	"encoding/base64"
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
		flags, _, threat := matchUncompressedBinaryDeser(b)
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
	for i, b := range inputs {
		var mask [4]uint64
		for _, c := range b {
			mask[c>>6] |= uint64(1) << (c & 63)
		}
		got, ok := inspectMaskedClassical(b, mask, len(b), true)
		want, found := inspectDeserializationAndClassical(b, "", true)
		if ok != found || got != want {
			t.Errorf("lane %d: got %+v, want %+v", i, got, want)
		}
	}
}

func TestClassicalFoldParity(t *testing.T) {
	for _, lit := range []string{"a", "class=", "a.b", "$type", "[]", "\x00", "\xfe", "UPPER", "__proto__"} {
		for offset := 0; offset <= 80; offset++ {
			var buf [96]byte
			for i := range buf {
				buf[i] = byte(i*7 + offset)
			}
			copy(buf[offset:], strings.ToUpper(lit))
			for _, n := range []int{63, 64, 65, offset + len(lit), len(buf)} {
				if containsMIMEFoldASCII(buf[:n], lit) != containsScalarFold(buf[:n], lit) {
					t.Fatalf("offset %d, length %d, literal %q", offset, n, lit)
				}
			}
		}
	}
	// A long immutable key must have the same semantics as a short one.
	for _, key := range []string{"args[__Proto__]", "constructor.prototype", "Constructor[Prototype]"} {
		if !hasPrototypePollutionPath(strings.Repeat("group.", 30) + key) {
			t.Fatal(key)
		}
	}
}

func TestPrototypeKeyAlignment(t *testing.T) {
	const marker = "__PrOtO__"
	for n := len(marker); n <= 21; n++ {
		for start := 0; start+len(marker) <= n; start++ {
			for _, pad := range []string{".", "[", "%", "a", "_", "\xff"} {
				key := strings.Repeat(pad, start) + marker + strings.Repeat(pad, n-start-len(marker))
				want := n == len(marker) || strings.ContainsAny(pad, ".[%")
				if got := hasPrototypePollutionPath(key); got != want {
					t.Fatalf("length %d, offset %d, pad %q: got %v, want %v", n, start, pad, got, want)
				}
			}
		}
	}
	for _, key := range []string{"x._proto__", "_proto__.", ".__pro_to__", ".__proto_", "__pr0to__"} {
		if hasPrototypePollutionPath(key) {
			t.Fatalf("near match %q", key)
		}
	}
	for _, key := range []string{"constructorPrototype", "PROTOTYPEconstructor"} {
		if !hasPrototypePollutionPath(key) {
			t.Fatalf("missed independent marker %q", key)
		}
	}
}

func TestGhostCommandRequiresChangedEvidence(t *testing.T) {
	for _, note := range []string{"curl manual & notes Į", "curl%20manual & notes Į", "curl manual & notes %ĳ1"} {
		if m, ok := inspectGhostBits([]byte(note), false, false); ok && m.chain == "ghostbits_cmdi" {
			t.Fatal("unrelated Unicode attributed to command evidence")
		}
	}
	// Check coordinates across a 64-bit boundary and after a folded byte.
	var w ghostCastWindow
	w.reset()
	for i, c := range []byte(strings.Repeat(" ", 62) + "%31curl notes & help") {
		w.pushUnit(c, 1, i == 63 || i == 66, i, i+1)
	}
	var mask [16]uint64
	folded, ok := foldGhostHexLookups(&w, nil, &mask)
	if !ok || mask[0] != 1<<62 || mask[1] != 1 || !hasGhostCMDi(folded, &mask) {
		t.Fatal("lost folded command coordinates")
	}
}

// A conversion of an immutable long key to []byte escaped to the heap
// in the field loop. Keep construction outside the measured section.
func TestClassicalLongKeyAllocations(t *testing.T) {
	prefix := strings.Repeat("profile.properties.", 20)
	keys := []string{prefix + "shipping_address", prefix + "Constructor.Prototype", prefix + "[__PrOtO__]"}
	if n := testing.AllocsPerRun(32, func() {
		for i, k := range keys {
			if hasPrototypePollutionPath(k) != (i > 0) {
				t.Fatal("incorrect key decision", i)
			}
		}
	}); n != 0 {
		t.Fatalf("long key checks allocated %.2f times per group", n)
	}
}

// The two-byte prefilter may collide. It must still validate every
// remaining byte, respect token boundaries and accept the last legal start.
func TestClassicalPrefixBoundaries(t *testing.T) {
	for _, p := range b64FixedPrefixes {
		token := append(bytes.Clone(p), bytes.Repeat([]byte{'x'}, max(0, 12-len(p)))...)
		for _, n := range []int{0, 1, 63, 64, 65, 4097} {
			b := append(bytes.Repeat([]byte{' '}, n), token...)
			if got := findBase64DeserCandidateIdx(b); got != n {
				t.Fatalf("offset %d got %d", n, got)
			}
			if findBase64DeserCandidateIdx(b[:len(b)-1]) != -1 {
				t.Fatal("short candidate accepted")
			}
			b[n+1] ^= 64
			if findBase64DeserCandidateIdx(b) != -1 {
				t.Fatal("prefix bitmap collision accepted")
			}
		}
		if findBase64DeserCandidateIdx(append([]byte("a"), token...)) != -1 {
			t.Fatal("matched inside a token")
		}
	}
}

func TestClassicalExpressionOpenerParity(t *testing.T) {
	// Keep the former independent searches as a reference, including
	// partial triplets, mixed-case hex and unaligned views.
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
				if hasExpressionOpener(b) != literal || hasEncodedExpressionOpener(b) != encoded {
					t.Fatalf("offset %d, token %q: want literal=%v encoded=%v", offset, token[:n], literal, encoded)
				}
			}
		}
	}
}

func TestPolymorphicKeyBoundary(t *testing.T) {
	for _, prefix := range []string{"", ".", "key.", "a.b.", "field", strings.Repeat("path.", 64), "路径.字段."} {
		for _, suffix := range []string{"", "@type", "@class", "$type", "__type", "@Class", "x__type", ".@type.", "..$type", "@type\x00"} {
			key := prefix + suffix
			component := key[strings.LastIndexByte(key, '.')+1:]
			java, dollar := isPolymorphicTypeKeyName(key)
			if java != (component == "@type" || component == "@class") ||
				dollar != (component == "$type" || component == "__type") {
				t.Fatalf("unexpected discriminator for %q: %t, %t", key, java, dollar)
			}
		}
	}
}

// No flagged prefix is required for a qualified reference. Its spelling,
// including mixed case and whitespace, must still reach the full verifier.
func TestClassicalFieldQualifiedName(t *testing.T) {
	for _, prefix := range []string{"Runtime.", "org.apache.commons.collections.functors.", "ORG.APACHE.COMMONS.COLLECTIONS4.FUNCTORS."} {
		for _, class := range []string{"CloneTransformer", "InvokerTransformer", "InstantiateFactory", "PrototypeCloneFactory", "PrototypeSerializationFactory"} {
			name := prefix + class
			for _, v := range []string{name, " \t" + name + "\n", strings.ToUpper(name), name + strings.Repeat(" ", 128-len(name)), name + "Archive", "catalog." + name} {
				raw := []byte(v)
				var mask [4]uint64
				for _, b := range raw {
					mask[b>>6] |= 1 << (b & 63)
				}
				got, hit := inspectClassicalField(raw, mask, true, checkAll)
				want, ok := inspectClassicalPlanMaskedFixed(raw, "", true, 0, 0, mask, true, false)
				if got != want || hit != ok || hit != runtimeFactoryRef(raw) {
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

func hasPrototypePollutionPath(name string) bool { return bindingOf(name)&bindingPrototype != 0 }
func isPolymorphicTypeKeyName(name string) (bool, bool) {
	k := bindingOf(name)
	return k&bindingJava != 0, k&bindingDollar != 0
}
