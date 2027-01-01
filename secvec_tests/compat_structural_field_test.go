package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
)

func TestFieldHistogramProjection(t *testing.T) {
	ratio := func(a, b float32) float32 {
		if a <= 0 || b <= 0 {
			return 0
		}
		return min(1, a/b)
	}

	// Check individual bins, empty blocks, mixed binary content and counts
	// on either side of both implementations' logarithm table boundaries.
	check := func(p ragel.FieldProfile) {
		t.Helper()
		projection, ok := secvec.ProjectInterpretation(ragel.FieldView{Summary: &ragel.SyntaxSummary{}, Profile: &p})
		if !ok {
			t.Fatal("profile projection")
		}
		x := projection.Vector[:96]
		var counts [8]int
		var distinct, symbols, vowels, peak int
		for i, c := range p.Frequency {
			if c == 0 {
				continue
			}
			b, n := byte(i), int(c)
			distinct++
			peak = max(peak, n)
			switch {
			case 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z':
				counts[0] += n
				if strings.IndexByte("AEIOUaeiou", b) >= 0 {
					vowels += n
				}
			case '0' <= b && b <= '9':
				counts[1] += n
			case strings.IndexByte(" \t\r\n", b) >= 0:
				counts[2] += n
			case b < 32 || b == 127:
				counts[3] += n
			case b >= 128:
				counts[4] += n
			default:
				counts[5] += n
				symbols++
			}
			switch b {
			case 39, 34, 96:
				counts[6] += n
			case '(', ')', '[', ']', '{', '}', '<', '>':
				counts[7] += n
			}
		}
		n := int(p.Bytes)
		if x[1] != projector.Clamp(p.Entropy()/8) ||
			x[2] != ratio(float32(distinct), float32(n)) ||
			x[3] != ratio(float32(symbols), float32(min(n, 20))) ||
			x[23] != ratio(float32(peak), float32(n)) {
			t.Fatalf("histogram of %d bytes, entropy %g want %g", n, x[1], p.Entropy()/8)
		}
		for j, c := range counts {
			if x[4+j] != ratio(float32(c), float32(n)) {
				t.Fatalf("%d bytes, density %d got %g count %d", n, j, x[4+j], c)
			}
		}
		if n != 0 && x[20] != projector.NaturalTextLike(n, p.ValidUTF8, counts[4], counts[0], vowels, counts[2], counts[5]) {
			t.Fatal("natural text score", n)
		}
	}
	var all ragel.FieldProfile
	check(all)
	for i := range all.Frequency {
		n := [...]uint32{1, 2, 3, 255, 256, 4095, 4096, 4097}[i%8]
		one := ragel.FieldProfile{Bytes: n, ValidUTF8: i < 128}
		one.Frequency[i] = n
		check(one)
		all.Bytes += n
		all.Frequency[i] = n
		check(all)
	}
}
