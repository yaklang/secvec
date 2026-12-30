//go:build minirehs_regions

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var identifierLeads = fieldplan.CompileWireForms("P[DH]", "(?i:eyj|ro0a|gasv|ac[- :]?ed)")
var identifierReduction = func() *ragel.WordReduction {
	p, err := ragel.CompileWordReduction(ragel.WordReductionSpec{Prefix: identifierLeads, OmitFieldStats: true})
	if err != nil {
		panic(err)
	}
	return p
}()
var unclassifiedWords = func() *ragel.TextPlan {
	p, err := ragel.CompileTextPlan(ragel.TextSpec{})
	if err != nil {
		panic(err)
	}
	return p
}()

// IdentifierLeads shares the case-sensitive and folded prefix classes
// with plain, transformed and list word readers.
func IdentifierLeads() *ragel.ASCIIClassifier { return identifierLeads }

// IdentifierReduction has no field-level statistics subscription.
func IdentifierReduction() *ragel.WordReduction { return identifierReduction }

// PlainWords is the text production without additional role classifiers.
func PlainWords() *ragel.TextPlan { return unclassifiedWords }
