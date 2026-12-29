package secvec_tests

import (
	"bytes"
	"slices"
	"testing"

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
