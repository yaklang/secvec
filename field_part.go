package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// All roles share the vocabulary. The stream only activates the value
// grammar after a marker and isolates the identity table per spelling.
var partReduction = ragel.NewLineReduction(plans.PartBindings(), (*projector.PartAuthority).Observe)

// PartBindings returns detached line facts on the selected action track.
// Offsets belong to that field. Use ActionRawSpan while the subscription
// is live to map an interval to the absolute transport envelope.
func (f FieldActionFacts) PartBindings(track ragel.TrackKind) (projector.PartAuthority, ragel.LineBindingFacts, bool) {
	return partReduction.Committed(f.Actions.Literals(track))
}

type partLineFacts struct {
	pairs projector.PartAuthority
	lines ragel.LineBindingFacts
}

// Standalone body excerpts can lack an enclosing delimiter. Their
// origin and framing differ from the outer request's field table.
func capturePartLines(p *ragel.LineBindingPlan, b []byte, base int) (f partLineFacts) {
	var r ragel.LineBindingReader
	if err := r.Reset(p, base); err != nil {
		f.lines.Status = ragel.Invalid
		return
	}
	if err := r.Feed(b, true, f.pairs.Observe); err != nil {
		f.lines.Status = ragel.Invalid
		return
	}
	f.lines = r.Facts()
	return
}

// A scalar can use an exact field subscription even when only its
// outer ASCII padding was removed. Header terms do not start or end in
// padding, and the line grammar trims both ends of every scalar value.
type partDecision struct {
	bound, conflict bool
}

func committedPartDecision(source ragel.LiteralProjection) partDecision {
	pairs, lines, bound := partReduction.Committed(source)
	return partDecision{bound: bound, conflict: lines.Marks&plans.PartFormData != 0 && pairs.Conflict}
}

func standalonePartDecision(b []byte) partDecision {
	f := capturePartLines(plans.PartBindings(), b, 0)
	return partDecision{bound: true, conflict: f.lines.Marks&plans.PartFormData != 0 && f.pairs.Conflict}
}
