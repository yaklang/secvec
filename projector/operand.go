package projector

import "github.com/yaklang/secvec/vecplan"

type LabelPlacement uint8

const (
	NoPlacement LabelPlacement = iota
	WordList
	TagList
	Caption
)

const latinLetters uint64 = (0x3ffffff << 1) | (0x3ffffff << 33)

func captionAlphabet(m [4]uint64) bool {
	return m[0]&^(uint64(1)<<' '|1<<'&') == 0 && m[1]&^(latinLetters|1<<('|'&63)) == 0 && m[2]|m[3] == 0
}

// OperandPosition requires the complete neighboring words as well as
// their context. A closed caption can explain a partial timing cue. A
// plain list cannot. The original model score and features are unchanged.
func OperandPosition(f vecplan.OperandFacts, timer bool) LabelPlacement {
	plain := captionAlphabet(f.Mask)
	if timer && !plain {
		return NoPlacement
	}
	if f.BarPair || f.SemiPair {
		if timer || !f.Aligned || !f.LeftWord || !f.RightWord {
			return NoPlacement
		}
		if f.StartsWord && f.EndsWord && 2 <= f.Symbols && f.Symbols <= 3 && f.Letters+f.Symbols == f.Width {
			m := f.Mask
			if f.BarPair {
				m[1] &^= 1 << ('|' & 63)
			} else {
				m[0] &^= 1 << ';'
			}
			if m[0] == 0 && m[1]&^latinLetters == 0 && m[2]|m[3] == 0 {
				return WordList
			}
		}
		if f.Object && f.Property && f.NextSeparator {
			return TagList
		}
	}
	if f.JoinedWords && f.Spaces >= 4 && f.Letters >= 16 {
		if f.Object || f.Array {
			if f.QuotedEnd || f.LabelEnd {
				return Caption
			}
		} else if f.PlainEnd && plain && f.Symbols <= 4 {
			return Caption
		}
	}
	return NoPlacement
}
