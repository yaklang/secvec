package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Only the complete, aligned neighborhood of a single action can explain
// a list. A partial action or an independent cue must survive projection.
func (p *payloadActions) operandPlacement(delivery ragel.FlowActions, width int, active uint64) labelPlacement {
	if p == nil || delivery.Status() != 0 || active&operandHints == 0 || active&^(operandHints|timerHints) != 0 {
		return noPlacement
	}
	st, a := delivery.Statistics(), delivery.Results()
	if width != st.BytesTotal || width == 0 || a.AnyFlag(p.flags.commandAction) || a.AnyFlag(p.flags.templateOperand) {
		return noPlacement
	}
	tr := ragel.TrackRaw
	if st.HasDecoded {
		if !st.SingleLayerURL && st.URLEncBytes != 0 || st.NestedLayers > 1 {
			return noPlacement
		}
		tr = ragel.TrackDecoded
	}
	pos, observed := a.ChainPositions(tr)
	if !observed || pos.Incomplete || pos.Disjoint != 1 {
		return noPlacement
	}
	id := p.ids.cmdShellExec
	if a.Chain(tr, id).Unfenced != 1 {
		return noPlacement
	}
	facts, ok := vecplan.CaptureOperand(a, tr, id, &st, delivery.Coordinates())
	if !ok || facts.Object && tr == ragel.TrackRaw && (st.Freq['{'] != 1 || st.Freq['}'] != 1) {
		return noPlacement
	}
	return projector.OperandPosition(facts, active&timerHints != 0)
}
