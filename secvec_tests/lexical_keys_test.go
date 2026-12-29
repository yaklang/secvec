package secvec_tests

import (
	"bytes"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func referenceLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

// This reference is independent of the compiled Go and native projections.
func referenceGramHash(x uint64) uint64 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
func compareLexicalRows(t testing.TB, p *secvec.LexicalProjector, raw []byte, n int) ([64]float32, [64]float32) {
	t.Helper()
	var keys vecplan.LexicalKeys
	keys.Collect(raw)
	original := keys
	got, ok := p.Project(&keys, n)
	if !ok || keys != original {
		t.Fatal("indexed projection changed or rejected keys")
	}
	want, ok := p.Dense(&keys, n)
	if !ok || keys != original {
		t.Fatal("dense projection changed or rejected keys")
	}
	return got, want
}

func TestLexicalKeyStream(t *testing.T) {
	p := vecplan.LexicalKeyPlan()
	data := bytes.Repeat([]byte("aB\tC\r\n\xff"), 2048)
	for _, n := range []int{0, 1, 2, 3, 4, 5, 97, 98, 99, 100, 130, 131, 132, 194, 195, 196, 255, 256, 4096, 8193} {
		var full vecplan.LexicalKeys
		full.Collect(data[:n])
		for _, width := range []int{1, 2, 3, 4, 5, 16, 31, 96, 512, 8096} {
			var dst [vecplan.LexicalKeyCapacity]uint16
			r := p.Start(n, dst[:])
			i := 0
			for i+width < n {
				if k, status := r.Feed(data[i:i+width], false); status != ragel.Partial || k != 0 {
					t.Fatalf("early delivery %d", i)
				}
				i += width
			}
			k, status := r.Feed(data[i:n], true)
			if status != 0 || r.Visits() > n || !slices.Equal(full.Index[:full.Count], dst[:k]) {
				t.Fatalf("size %d chunk %d visits %d", n, width, r.Visits())
			}
		}
		if a := testing.AllocsPerRun(50, func() { full.Collect(data[:n]) }); a != 0 {
			t.Fatalf("key projection allocated %g", a)
		}
	}
}

func TestLexicalDetachedProjection(t *testing.T) {
	weights := make([]int8, vecplan.LexicalBuckets*16)
	var keys vecplan.LexicalKeys
	keys.Collect([]byte("ABC"))
	row := int(keys.Index[0]&(vecplan.LexicalBuckets-1)) * 16
	weights[row] = 1
	p, err := secvec.CompileLexicalProjector(16, 1, weights)
	if err != nil {
		t.Fatal(err)
	}
	clear(weights)
	a, b := compareLexicalRows(t, p, []byte("ABC"), 16)
	if a != b || a[0] == 0 {
		t.Fatal("projector borrowed mutable input")
	}
	for _, n := range []int{-1, 65} {
		if _, ok := p.Project(&keys, n); ok {
			t.Fatal("invalid dimension")
		}
	}
	if _, err := secvec.CompileLexicalProjector(17, 1, weights); err == nil {
		t.Fatal("partial row accepted")
	}
}
