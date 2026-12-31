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
