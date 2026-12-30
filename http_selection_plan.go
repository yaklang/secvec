package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func selectionSyntax(plan *ragel.TextPlan, b []byte, prototype bool) uint8 {
	r := plan.Start(nil)
	if r.Feed(b, true, nil) != 0 {
		return 0
	}
	return projector.Selection(vecplan.CommittedSelection(&r), prototype)
}

func checkStaticGraphQLL2(view []byte) bool {
	return len(view) >= 12 && len(view) <= 4096 && selectionSyntax(vecplan.SelectionText(true), view, false)&vecplan.SelectionLocal != 0
}
