//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestPredicateReductionAlreadyIncludesDepth(t *testing.T) {
	for id := secvec.LampID(0); id < secvec.NumIslandLamps; id++ {
		m := secvec.LampBit(id)
		if !secvec.PredicateLampsMask.Has(id) {
			continue
		}
		for _, lang := range []bool{false, true} {
			if secvec.LampsToActiveGrammars(m, lang) != secvec.LampsToActiveGrammars(m|secvec.LampBit(secvec.LampBracketOverflow), lang) {
				t.Fatalf("predicate %s needs a separate depth activation", id)
			}
		}
	}
}
