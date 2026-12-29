package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Exercise compilation before init populates the old runtime tables.
var testScalarRollupPlan = fieldplan.ScalarRollup()

// Offline oracle only. The three scalar reducers take their structural
// proof from the caller, so this also stresses every representable width
// without changing the widths accepted by any production grammar.
func TestFactScalarDifferential(t *testing.T) {
	plan := testScalarRollupPlan
	var reader ragel.RollupReader
	total := 0
	golden := sha256.New()
	check := func(kind scalarKind, s string) {
		t.Helper()
		known := strings.EqualFold(s, "true") || strings.EqualFold(s, "false")
		var want PVec2x
		projectScalar([]byte(s), kind, &want)
		if err := binary.Write(golden, binary.LittleEndian, want); err != nil {
			t.Fatal(err)
		}
		reader.Reset(plan)
		for i := 0; i < len(s); i++ {
			reader.Put(s[i])
		}
		got, ok := projectFactScalar(reader.Finish(), kind, known)
		if !ok {
			t.Fatalf("case %d kind %d width %d: missing projection", total, kind, len(s))
		}
		for j := range want {
			a, b := math.Float32bits(got[j]), math.Float32bits(want[j])
			if a != b {
				t.Fatalf("case %d kind %d width %d dimension %d: %08x want %08x", total, kind, len(s), j, a, b)
			}
		}
		total++
	}
	for _, name := range []string{"true", "TRUE", "False", "fAlSe", "null", "Blue", "light", "Tea", "aaAA_07-aAa", "Section_7", "Shelf-A01"} {
		check(cleanIdent, name)
	}
	for _, sample := range []string{"12345678-abcd-ABCD-9876-12ab34cd56ef", "abcdabcd-abcd-ABCD-abcd-ABCDABCDABCD"} {
		check(cleanHex, sample)
	}
	for n := 1; n <= 64; n++ {
		repeated := func(pattern string) string { return strings.Repeat(pattern, n/len(pattern)+1)[:n] }
		check(cleanNumber, repeated("712"))
		check(cleanNumber, repeated("6"))
		if n > 1 {
			check(cleanNumber, "-"+repeated("45089")[:n-1])
			check(cleanNumber, "+"+repeated("700")[:n-1])
		}
		for _, word := range []string{"a", "aaBbCC", "Abc123", "A1-2_bC", "aAaAaAabc", "a123456789", "section-12_A", "aaaaaaaaaaaaaaaaaaaaaaaabC3D5e7F9GhIjklMnOPqRsTuvwXyZ019"} {
			check(cleanIdent, repeated(word))
		}
		for _, word := range []string{"abcD123eF", "ABCDEF0123456789abcdef", "00000aA", "aBcDefabcDEF"} {
			check(cleanHex, repeated(word))
		}
	}
	// Deterministic, nonuniform synthetic cases cover changes in the
	// order of floating-point additions in overlapping entropy windows.
	seed := uint32(19)
	for _, tc := range []struct {
		k        scalarKind
		alphabet string
	}{
		{cleanNumber, "0123456789"},
		{cleanIdent, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"},
		{cleanHex, "abcdef0123456789ABCDEF"},
	} {
		var b [64]byte
		for i := 0; i < 16*64; i++ {
			n := i%64 + 1
			for j := 0; j < n; j++ {
				seed = 1664525*seed + 1013904223
				span := min(len(tc.alphabet), 1+(i/64+1)*(1+j/12))
				b[j] = tc.alphabet[int(seed>>8)%span]
			}
			check(tc.k, string(b[:n]))
		}
	}
	// Aggregate of the 4,107 independently generated scalar vectors from
	// the retired projection, before replacing the production implementation.
	if fmt.Sprintf("%x", golden.Sum(nil)) != "f3d3bf5aec89d317552113717381b1a06341f1945c116bc72605d1c323fb20f0" {
		t.Fatal("scalar vectors differ from the original projection")
	}
	t.Logf("%d cases, %d dimensions compared bitwise", total, total*DimPVec2x)
}
