//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

var identifierLeadForms = vecplan.IdentifierLeads()

func acceptIdentifierWord(w ragel.WordFacts) bool { return projector.AcceptIdentifier(w) }

// Spelling is a lexical fact. Its model weight belongs to SecVec.
func httpWordFit(p fieldplan.HTTPWordPlan, id int) float32 {
	if p.Alphabetic(id) {
		return 1
	}
	return 0.32
}
