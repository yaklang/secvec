//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

type argumentLabelObservation struct {
	phase, end, count int
	assignment        HTTPFieldSpan
	summary           ragel.SyntaxSummary
}

func projectArgumentLabels(s *ragel.OperandSummary, size int) (v argumentLabelObservation) {
	v.phase = labelInvalid
	v.summary = s.Syntax
	f := vecplan.LabelRelations(s, size, fieldplan.MaxArgumentBytes)
	v.end, v.count = f.End, f.Count
	switch {
	case f.List:
		v.phase = listDone
	case f.Localized:
		v.phase = recordDone
	case f.Event:
		v.phase = eventDone
		v.assignment = HTTPFieldSpan{Start: f.Start, End: f.EqualEnd}
	}
	return
}
