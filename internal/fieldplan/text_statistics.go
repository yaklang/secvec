package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Independent counter slots allow projections to share the same alphabet.
const (
	SpaceCount = iota
	WeirdCount
	HighCount
	ControlCount
	CarrierCount
	PointCount
	SlashCount
	EscapeCount
)

func TextPopulation() *ragel.Population {
	isASCIIAlpha := func(b byte) bool { return b|32 >= 'a' && b|32 <= 'z' }
	var totals [256]uint8
	var trim [256]bool
	for i := range totals {
		b := byte(i)
		switch {
		case b == ' ' || b >= 9 && b <= 13:
			trim[b] = true
			totals[b] |= 1 << SpaceCount
			if b != ' ' {
				totals[b] |= 1 << WeirdCount
			}
		case b >= 128:
			totals[b] |= 1 << HighCount
		case b < 32 || b == 127:
			totals[b] |= 1 << ControlCount
		case b == '.':
			totals[b] |= 1 << PointCount
		case b == '\\':
			totals[b] |= 1 << EscapeCount
		}
		if b == '/' {
			totals[b] |= 1 << SlashCount
		}
		if isASCIIAlpha(b) || b-'0' <= 9 || b == '+' || b == '=' || b == '-' || b == '_' || b == '/' {
			totals[b] |= 1 << CarrierCount
		}
	}
	var symbols [256]bool
	for i := 33; i < 127; i++ {
		symbols[i] = !isASCIIAlpha(byte(i)) && byte(i)-'0' > 9
	}

	return &ragel.Population{Counted: symbols, Totals: totals, Trim: trim}
}
