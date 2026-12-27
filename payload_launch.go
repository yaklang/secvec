package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

func (s *payloadStream) launchWitness(r *PayloadDetection) bool {
	st := &s.ws.sc.Stats
	context := fielddecision.PayloadContext{Alerted: r.Alert, Vetoed: r.Prediction.AllowlistVetoed, Quoted: s.sum.inCodeFence, HasFence: st.HasFences, WireWidth: len(s.raw), ViewWidth: len(s.bytes), Scanned: st.BytesTotal, Nulls: st.NullBytes, High: st.HighBytes}
	if !context.AllowsArgument() {
		return false
	}
	f := fielddecision.ArgumentFacts{Raw: s.ws.sc.TrackReg(ragel.TrackRaw, s.engine.regs.scalarLaunch), HasDerived: st.HasDecoded}
	if st.HasDecoded && (f.Raw < launchPipeline || f.Raw > launchAddress) {
		f.Derived = s.ws.sc.TrackReg(ragel.TrackDecoded, s.engine.regs.scalarLaunch)
	}
	id, decoded := f.Selected()
	var role string
	switch id {
	case launchCommand:
		role = "shell_command"
	case launchPipeline:
		role = "transfer_pipeline"
	case launchProcess:
		role = "inline_process"
	case launchAddress:
		role = "process_address"
	default:
		return false
	}
	r.Alert, r.Review, r.Family = true, false, ClassCMDi
	r.Source, r.Risk = PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{Localized: true, ByteEnd: len(s.raw), DominantChain: role, Decoded: decoded}
	return true
}
