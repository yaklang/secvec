package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func compileIdentifierPlan(t *identRejectTable) *ragel.WordPlan { return fieldplan.WordPlan(t) }

type gatePatternCollector struct {
	identRejectPairs identRejectTable
}

func (gc *gatePatternCollector) markIdent3Gram(s string) {
	if len(s) < 3 {
		return
	}
	i0 := identCharIdxLUT[s[0]]
	i1 := identCharIdxLUT[s[1]]
	i2 := identCharIdxLUT[s[2]]
	if i0 == 0 || i1 == 0 || i2 == 0 {
		return
	}
	gc.identRejectPairs[uint16(i0)*identStride+uint16(i1)] |= 1 << i2
}
