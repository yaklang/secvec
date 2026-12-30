package secvec

import (
	"bytes"
	"testing"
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
