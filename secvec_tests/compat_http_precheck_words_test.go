//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestHTTPPreWordDeclarations(t *testing.T) {
	p := fieldplan.HTTPWords()
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	for i := range alpha {
		for j := range alpha {
			b := []byte{alpha[i], alpha[j]}
			s := p.Reduce.Start(p.Index)
			var f ragel.WordFacts
			if s.Feed(b, true, func(w ragel.WordFacts) bool { f = w; return true }) != 0 ||
				!f.Final || f.Start != 0 || f.End != 2 ||
				(f.Prefix != 0) != isStage0Blocked2CharWord(b[0], b[1]) ||
				(f.Whole != 0) != (len(b) >= 2 && len(b) <= 10 && fieldplan.ActionForms().Classify(b) != 0) ||
				int(f.Exact) != p.Simple.Lookup(b) {
				t.Fatalf("declaration mismatch on pair %d/%d", i, j)
			}
		}
	}
}

// Independent reference for the complete two-character alphabet.
func isStage0Blocked2CharWord(b0, b1 byte) bool {
	switch (uint16(b0|0x20) << 8) | uint16(b1|0x20) {
	case 'i'<<8 | 'd', 'l'<<8 | 's', 's'<<8 | 'h', 'n'<<8 | 'c',
		'c'<<8 | 'p', 'm'<<8 | 'v', 'd'<<8 | 'd', 'r'<<8 | 'm',
		'p'<<8 | 's', 'v'<<8 | 'i', 'l'<<8 | 'n', 'd'<<8 | 'u',
		'd'<<8 | 'f', 'i'<<8 | 'p', 's'<<8 | 's', 'a'<<8 | 'r',
		'n'<<8 | 'm', 'l'<<8 | 'd', 'a'<<8 | 's', 'c'<<8 | 'c',
		'g'<<8 | 'o', 'p'<<8 | 'y', 'r'<<8 | 'b', 'p'<<8 | 'l',
		'j'<<8 | 's', 'o'<<8 | 'r', 'i'<<8 | 'n', 'i'<<8 | 's',
		'o'<<8 | 'n', 'i'<<8 | 'f', 'd'<<8 | 'o', 'w'<<8 | 's',
		's'<<8 | '3', 'g'<<8 | 's', 'd'<<8 | 'b':
		return true
	default:
		return false
	}
}
