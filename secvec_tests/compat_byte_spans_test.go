package secvec_tests

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/asciispan"
	"github.com/yaklang/secvec/vecplan"
)

func TestSegmentSpanKeepsLatePreBoundary(t *testing.T) {
	const target = 256
	for _, n := range []int{257, 258, 260, 271, 272, 273, 288, 319, 383, 491} {
		raw := bytes.Repeat([]byte{'a'}, n)
		raw = append(raw, "<pre>hello from the garden\n</pre>trailing paragraph"...)
		spans := secvec.SplitSegments(raw, target)
		want := []secvec.SegmentSpan{
			{Start: 0, End: n, Kind: secvec.SegKindParagraph},
			{Start: n, End: n + len("<pre>hello from the garden\n</pre>"), Kind: secvec.SegKindHTMLCodeBlock, StartsFence: true},
			{Start: n + len("<pre>hello from the garden\n</pre>"), End: len(raw), Kind: secvec.SegKindParagraph},
		}
		if !slices.Equal(spans, want) {
			t.Fatalf("length=%d spans=%+v want=%+v", n, spans, want)
		}
		// A closing tag on the same uninterrupted line remains in
		// the existing preformatted segment through the trailing text.
		raw = append(raw[:n], "<pre>hello from the garden</pre>trailing paragraph"...)
		want = want[:2]
		want[1].End = len(raw)
		if spans = secvec.SplitSegments(raw, target); !slices.Equal(spans, want) {
			t.Fatalf("inline length=%d spans=%+v want=%+v", n, spans, want)
		}

	}
}

var compatAlphabet = vecplan.Alphabet()

// Preserve SIMD delimiter coverage as an independent reference. Live
// JSON strings are now consumed by the compiled Minirehs plan.
var jsonSpan = func() *asciispan.Table {
	var class [256]uint16
	for b, f := range compatAlphabet {
		class[b] = uint16(f)
		if b == '"' || b == '\\' || b < 32 || b >= 128 {
			class[b] = asciispan.Stop
		}
	}
	return asciispan.New(class)
}()

// URL form fields substitute spaces for '+'. Carry the substitution
// separately so it cannot leak into the interpreted alphabet.
var (
	querySpan    = newQuerySpan(false)
	queryKeySpan = newQuerySpan(true)
)

func newQuerySpan(key bool) *asciispan.Table {
	var class [256]uint16
	for b, f := range compatAlphabet {
		class[b] = uint16(f)
	}
	class['&'] = asciispan.Stop
	if key {
		class['='] = asciispan.Stop
	}
	class['+'] = uint16(compatAlphabet[' '] | vecplan.SegmentPlus)
	return asciispan.New(class)
}

func TestHTTPSpanStopsBeforeDelimiter(t *testing.T) {
	for k := 0; k < 256; k++ {
		for _, c := range []byte{0, '\t', '\n', '"', '\\', 0x7f, 0x80, 0xff, '&', '+', '%', '='} {
			raw := append(bytes.Repeat([]byte("a"), k), c, '%', '+', '&', '\\', '"')
			var f uint16
			j := 0
			for ; j < len(raw); j++ {
				b := raw[j]
				if b < 32 || b >= 128 || b == '"' || b == '\\' {
					break
				}
				f |= compatAlphabet[b]
			}
			if n, seen := jsonSpan.Scan(raw); n != j || uint16(seen) != f {
				t.Fatalf("json n=%d c=%02x end=%d flags=%x", k, c, n, seen)
			}
			f = 0
			for j = 0; j < len(raw) && raw[j] != '&'; j++ {
				b := raw[j]
				if b == '+' {
					f |= vecplan.SegmentPlus
					b = ' '
				}
				f |= compatAlphabet[b]
			}
			if n, seen := querySpan.Scan(raw); n != j || uint16(seen) != f {
				t.Fatalf("form n=%d c=%02x end=%d flags=%x", k, c, n, seen)
			}
			if c == '=' {
				j, f = k, 0
				if k > 0 {
					f = compatAlphabet['a']
				}
			}
			if n, seen := queryKeySpan.Scan(raw); n != j || uint16(seen) != f {
				t.Fatalf("key n=%d c=%02x end=%d flags=%x", k, c, n, seen)
			}
		}
	}
}

func TestSegmentSpanClassUnion(t *testing.T) {
	r := rand.New(rand.NewSource(3823))
	for _, stop := range []uint16{vecplan.SegmentPlainStop, vecplan.SegmentQuoteStop, vecplan.SegmentLineStop, vecplan.SegmentBlockStop, vecplan.SegmentLongPlainStop, vecplan.SegmentLongQuoteStop} {
		var table [256]uint16
		for i, b := range compatAlphabet {
			table[i] = uint16(b)
			if b&stop != 0 {
				table[i] |= asciispan.Stop
			}
		}
		classifier := asciispan.New(table)
		for j := 0; j < 2048; j++ {
			var data [256]byte
			r.Read(data[:])
			for i := 0; i < j%len(data); i++ {
				if compatAlphabet[data[i]]&stop != 0 {
					data[i] = 'a'
				}
			}
			start := j & 15
			want, wf := start, vecplan.SegmentInspected
			for want < len(data) && compatAlphabet[data[want]]&stop == 0 {
				wf |= compatAlphabet[data[want]]
				want++
			}
			i, seen := classifier.Scan(data[start:])
			n, f := i+start, vecplan.SegmentInspected|uint16(seen)
			if n != want || f != wf {
				t.Fatalf("mode=%d j=%d got=(%d,%x) want=(%d,%x)", stop, j, n, f, want, wf)
			}
		}
	}
}

func TestTokenSearchBoundaryParity(t *testing.T) {
	rng := rand.New(rand.NewSource(110))
	for _, needle := range []string{"a", "aa", "ab", "b!", "!b", "0%", "\x00x", "\xff_", "content-type:", "key_value", "hello"} {
		plan := ragel.CompileFoldedLiteral(needle)
		if !plan.Canonical() {
			t.Fatal("non-canonical fixture")
		}
		for n := len(needle); n <= 145; n++ {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(rng.Intn(256))
			}
			for _, pos := range []int{-1, 0, 7, 8, 15, 16, 23, 24, n - len(needle)} {
				if pos+len(needle) > n {
					continue
				}
				view := slices.Clone(b)
				if pos >= 0 {
					for j := 0; j < len(needle); j++ {
						c := needle[j]
						if 'a' <= c && c <= 'z' && rng.Intn(2) == 0 {
							c -= 32
						}
						view[pos+j] = c
					}
				}
				folded := slices.Clone(view)
				for i, c := range folded {
					folded[i] = referenceLowerByte(c)
				}
				if got, want := plan.Index(view), bytes.Index(folded, []byte(needle)); got != want {
					t.Fatalf("n=%d pos=%d needle=%q got %d want %d", n, pos, needle, got, want)
				}
			}
		}
	}
}
