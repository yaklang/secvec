package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// ExpressionColumns associates local structural subscriptions with value
// roles. The query may additionally interpret literal plus as a gap.
// Percent-produced plus and the original spelling are never changed.
func ExpressionColumns() ragel.ColumnDemand {
	return ragel.ColumnDemand{
		Parts:    1<<FlowQueryValue | 1<<FlowFormValue | 1<<FlowJSONString | 1<<FlowPartData,
		GapParts: 1 << FlowQueryValue, Gap: '+', Substitute: ' ',
		Products: vecplan.ExpressionProducts(),
	}
}

// PageLanguage assigns the shared complete-document language to user
// text roles. The second query interpretation never changes payload
// coordinates, field delimiters or the literal value.
func PageLanguage() (ragel.ValueLanguage, error) {
	p, err := vecplan.PageColumns()
	if err != nil {
		return ragel.ValueLanguage{}, err
	}
	d := ExpressionColumns()
	return ragel.ValueLanguage{Forms: p, Parts: d.Parts | 1<<FlowBody | 1<<FlowOpaque, AlternateParts: d.GapParts, Literal: d.Gap, Substitute: d.Substitute}, nil
}
