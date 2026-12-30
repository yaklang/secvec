package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestScalarDecodeMaskFollowsEmittedBytes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		form bool
		want string
	}{
		{"A+B%2B%20%00", true, "A B+ %00"},
		{"A+B%2B%20%00", false, "A+B+ %00"},
		{"%E6%96%87%E4%BB%B6%2Etxt", true, "文件.txt"},
		{"letter%09%0A%0D", false, "letter\t\n\r"},
	} {
		var storage [128]byte
		var mask, want [4]uint64
		b, ok := fieldplan.PercentDecoders().Proof(tc.form).Decode(storage[:0], []byte(tc.in), &mask)
		for _, c := range []byte(tc.want) {
			want[c>>6] |= uint64(1) << (c & 63)
		}
		if !ok || string(b) != tc.want || mask != want {
			t.Errorf("decoded %q into %q, mask %x, want %q, mask %x", tc.in, b, mask, tc.want, want)
		}
	}
}
