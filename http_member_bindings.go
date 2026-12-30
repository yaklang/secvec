package secvec

import (
	"math"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

func (g *jsonGrammar) descriptorNumber(first byte) descriptorValue {
	if !jsonDigit(first) && first != '-' || g.realNumber || g.decimal.Status&ragel.Overflow != 0 || g.decimal.Coefficient > math.MaxInt64 {
		return descriptorValue{}
	}
	n := int64(g.decimal.Coefficient)
	if g.decimal.Negative {
		n = -n
	}
	return descriptorValue{integer: true, n: n}
}

// escapedMemberValue collects only complete, bounded scalars from the
// JSON tokenizer. The tokenizer passes through literal runs unchanged
// and supplies each Unicode unit once. A skipped prefix, surrogate,
// other escape or overflow cannot establish a competing value.
type escapedMemberValue struct {
	data [morpheme.MaxVerifySpanBytes]byte
	n    int
}
