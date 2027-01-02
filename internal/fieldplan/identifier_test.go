package fieldplan

import "testing"

func TestIdentifierAlphabetAndTerminals(t *testing.T) {
	code := Alphabet()
	var seen Trigrams
	for _, w := range terminals {
		if len(w) != 3 {
			t.Fatal("terminal length")
		}
		i, j, k := code[w[0]], code[w[1]], code[w[2]]
		idx, bit := int(i)*IdentifierStride+int(j), uint64(1)<<k
		if i == 0 || j == 0 || k == 0 || seen[idx]&bit != 0 {
			t.Fatal("invalid or duplicate terminal")
		}
		seen[idx] |= bit
	}
	if seen != IdentifierTable() {
		t.Fatal("unreachable terminal")
	}
	for i := byte('a'); i <= 'z'; i++ {
		if code[i] != code[i-32] || code[i] == 0 {
			t.Fatal("fold mismatch")
		}
	}
	if Identifiers() != Identifiers() {
		t.Fatal("identity was not shared")
	}
}
