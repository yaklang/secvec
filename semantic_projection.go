package secvec

import "github.com/yaklang/minirehs/ragel"

// The teacher reads a subset of the interpretation schema. A bit marks
// one unit of work, not one coordinate: the entropy and density features,
// for instance, share a histogram walk. Diagnostics still request all
// coordinates. Neither view eligibility nor syntax budgets depend on this.
type interpretationPlan uint16

const (
	projectHistogram interpretationPlan = 1 << iota
	projectSequence
	projectGrammarPrefix
	projectGrammarBody
	projectSymbols
	projectMarkup
	projectSQL
	projectScript
	projectGrid
	projectDirect

	projectAll = projectHistogram | projectSequence | projectGrammarPrefix |
		projectGrammarBody | projectSymbols | projectMarkup | projectSQL | projectScript | projectGrid
)

func interpretationDemand(i uint16) interpretationPlan {
	switch {
	case i == 21 || i == 22: // differences between byte and sequence entropies
		return projectHistogram | projectSequence
	case i < 12 || i >= 16 && i < 19 || i >= 20 && i < 32:
		return projectHistogram
	case i < 47:
		return 0 // direct counts, sketch, validity and coverage flags
	case i < 80:
		return projectSequence
	case i < 96:
		return projectGrammarPrefix
	case i < 176:
		return projectGrammarBody
	case i < 192:
		return projectSymbols
	case i < 228:
		return projectMarkup
	case i < 272:
		return projectSQL
	case i < 352:
		return projectScript
	case int(i) < semanticWidth:
		return projectGrid
	}
	return 0 // leaf or joint lexical suffix
}

func (plan interpretationPlan) observers(o *ragel.SyntaxOptions) {
	o.Sequence = plan&projectSequence != 0
	o.SQLRelations = plan&projectSQL != 0
	o.MarkupRelations = plan&projectMarkup != 0
	o.JavaScriptRelations = plan&projectScript != 0
	o.Footprint = plan&projectGrid != 0
}

// Decoded terminal hypotheses must still contain both letters
// and whitespace, even when the model itself never reads their densities.
func (plan interpretationPlan) separated(x *semanticInput, p *ragel.FieldProfile) bool {
	if plan&projectHistogram != 0 {
		return x.values[4] > 0 && x.values[6] > 0
	}
	f := &p.Frequency
	if f[' ']|f['\t']|f['\r']|f['\n'] == 0 {
		return false
	}
	for i := 'A'; i <= 'Z'; i++ {
		if f[i]|f[i+32] != 0 {
			return true
		}
	}
	return false
}
