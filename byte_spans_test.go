package secvec

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"

	"github.com/yaklang/secvec/internal/asciispan"
)

func TestOperandSpanParity(t *testing.T) {
	for c := 0; c < 256; c++ {
		ch := byte(c)
		for n := 0; n < 256; n++ {
			x := byte(n)
			if eqFoldASCII([]byte{ch}, []byte{x}) != (asciiLowerLUT[ch] == asciiLowerLUT[x]) {
				t.Fatalf("fold mismatch %x vs %x", ch, x)
			}
		}
		for at := 0; at <= 80; at++ {
			// A byte differing in bit 0 immediately after the match can
			// share a subtraction borrow. It must never win the position.
			b := bytes.Repeat([]byte{ch ^ 1}, 80)
			if at < len(b) {
				b[at] = ch
			}
			if got, want := findByte(b, ch), bytes.IndexByte(b, ch); got != want {
				t.Fatalf("byte %x at %d: got %d want %d", ch, at, got, want)
			}
			needle := string([]byte{asciiLowerLUT[ch], asciiLowerLUT[ch^1]})
			want := at
			if at+1 >= len(b) {
				want = -1
			}
			if got := seekToken(b, needle); got != want {
				t.Fatalf("token %x at %d: got %d want %d", needle, at, got, want)
			}
		}
	}
	for i := 0; i < 96; i++ {
		for _, sep := range []byte{' ', '\t', '\n', '\r', 0, 0x85, 0xff} {
			b := bytes.Repeat([]byte("k"), 96)
			b[i] = sep
			a, z := programWord(b)
			n := bytes.IndexAny(b, " \t")
			if n < 0 {
				n = len(b)
			}
			if !bytes.Equal(a, b[:n]) || !bytes.Equal(z, trimScalar(b[n:])) {
				t.Fatalf("word separator %x at %d", sep, i)
			}
		}
	}
}

func TestSegmentSpanClassUnion(t *testing.T) {
	r := rand.New(rand.NewSource(3823))
	for _, stop := range []segmentFlags{segmentPlainStop, segmentQuoteStop, segmentLineStop, segmentBlockStop, segmentLongPlainStop, segmentLongQuoteStop} {
		var table [256]uint16
		for i, b := range segmentByte {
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
			i, seen := classifier.Scan(data[start:])
			n, f := i+start, segmentInspected|segmentFlags(seen)
			if n != want || f != wf {
				t.Fatalf("mode=%d j=%d got=(%d,%x) want=(%d,%x)", stop, j, n, f, want, wf)
			}
		}
	}
}

func TestTokenSearchBoundaryParity(t *testing.T) {
	rng := rand.New(rand.NewSource(110))
	for _, needle := range []string{"a", "aa", "ab", "b!", "!b", "0%", "\x00x", "\xff_", "content-type:", "key_value", "hello"} {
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
					folded[i] = asciiLowerLUT[c]
				}
				if got, want := seekToken(view, needle), bytes.Index(folded, []byte(needle)); got != want {
					t.Fatalf("n=%d pos=%d needle=%q got %d want %d", n, pos, needle, got, want)
				}
			}
		}
	}
}
