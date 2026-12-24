package secvec

import "github.com/yaklang/minirehs/ragel"

func (s *payloadStream) launchWitness(r *PayloadDetection) bool {
	st := &s.ws.sc.Stats
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || st.HasFences ||
		len(s.raw) != len(s.bytes) || st.BytesTotal != len(s.raw) || st.NullBytes+st.HighBytes != 0 {
		return false
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		var role string
		switch s.ws.sc.TrackReg(tr, s.engine.regs.scalarLaunch) {
		case launchCommand:
			role = "shell_command"
		case launchPipeline:
			role = "transfer_pipeline"
		case launchProcess:
			role = "inline_process"
		case launchAddress:
			role = "process_address"
		default:
			continue
		}
		r.Alert, r.Review, r.Family = true, false, ClassCMDi
		r.Source, r.Risk = PayloadFromBehavior, 1
		r.Evidence = PayloadMatch{Localized: true, ByteEnd: len(s.raw), DominantChain: role, Decoded: tr == ragel.TrackDecoded}
		return true
	}
	return false
}
