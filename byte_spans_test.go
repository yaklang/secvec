package secvec

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"
)

func TestSegmentSpanKeepsLatePreBoundary(t *testing.T) {
	const target = 256
	for _, n := range []int{257, 258, 260, 271, 272, 273, 288, 319, 383, 491} {
		raw := bytes.Repeat([]byte{'a'}, n)
		raw = append(raw, "<pre>hello from the garden\n</pre>trailing paragraph"...)
		spans := SplitSegments(raw, target)
		want := []SegmentSpan{
			{Start: 0, End: n, Kind: SegKindParagraph},
			{Start: n, End: n + len("<pre>hello from the garden\n</pre>"), Kind: SegKindHTMLCodeBlock, StartsFence: true},
			{Start: n + len("<pre>hello from the garden\n</pre>"), End: len(raw), Kind: SegKindParagraph},
		}
		if !slices.Equal(spans, want) {
			t.Fatalf("length=%d spans=%+v want=%+v", n, spans, want)
		}
		// A closing tag on the same uninterrupted line remains in
		// the existing preformatted segment through the trailing text.
		raw = append(raw[:n], "<pre>hello from the garden</pre>trailing paragraph"...)
		want = want[:2]
		want[1].End = len(raw)
		if spans = SplitSegments(raw, target); !slices.Equal(spans, want) {
			t.Fatalf("inline length=%d spans=%+v want=%+v", n, spans, want)
		}

	}
}

func TestSegmentSpanClassUnion(t *testing.T) {
	r := rand.New(rand.NewSource(3823))
	for _, stop := range []segmentFlags{segmentPlainStop, segmentQuoteStop, segmentLineStop, segmentBlockStop, segmentLongPlainStop, segmentLongQuoteStop} {
		for j := 0; j < 2048; j++ {
			var data [256]byte
			r.Read(data[:])
			for i := 0; i < j%len(data); i++ {
				if segmentByte[data[i]]&stop != 0 {
					data[i] = 'a'
				}
			}
			start := j & 15
			want, wf := start, segmentInspected
			for want < len(data) && segmentByte[data[want]]&stop == 0 {
				wf |= segmentByte[data[want]]
				want++
			}
			n, f := skipSegmentBytes(data[:], start, stop, segmentInspected)
			if n != want || f != wf {
				t.Fatalf("mode=%d j=%d got=(%d,%x) want=(%d,%x)", stop, j, n, f, want, wf)
			}
		}
	}
}
func TestHTTPSpanStopsBeforeDelimiter(t *testing.T) {
	for k := 0; k < 256; k++ {
		for _, c := range []byte{0, '\t', '\n', '"', '\\', 0x7f, 0x80, 0xff, '&', '+', '%', '='} {
			raw := append(bytes.Repeat([]byte("a"), k), c, '%', '+', '&', '\\', '"')
			var f segmentFlags
			j := 0
			for ; j < len(raw); j++ {
				b := raw[j]
				if b < 32 || b >= 128 || b == '"' || b == '\\' {
					break
				}
				f |= segmentByte[b]
			}
			if n, seen := jsonSpan.Scan(raw); n != j || segmentFlags(seen) != f {
				t.Fatalf("json n=%d c=%02x end=%d flags=%x", k, c, n, seen)
			}
			f = 0
			for j = 0; j < len(raw) && raw[j] != '&'; j++ {
				b := raw[j]
				if b == '+' {
					f |= segmentPlus
					b = ' '
				}
				f |= segmentByte[b]
			}
			if n, seen := querySpan.Scan(raw); n != j || segmentFlags(seen) != f {
				t.Fatalf("form n=%d c=%02x end=%d flags=%x", k, c, n, seen)
			}
			if c == '=' {
				j, f = k, 0
				if k > 0 {
					f = segmentByte['a']
				}
			}
			if n, seen := queryKeySpan.Scan(raw); n != j || segmentFlags(seen) != f {
				t.Fatalf("key n=%d c=%02x end=%d flags=%x", k, c, n, seen)
			}
		}
	}
}
