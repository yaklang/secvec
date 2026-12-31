package vecplan

import "github.com/yaklang/minirehs/ragel"

// Binary prefixes that cannot be a plain textual scalar demand nested
// structural validation. Opaque printable payloads remain uninterpreted.
func ArgumentMembers(p *ragel.LengthPlan) (*ragel.LengthOperandPlan, error) {
	var nested [256]bool
	for i := range nested {
		nested[i] = i < 0x20
	}
	return p.OperandSummary(nested, 64)
}
