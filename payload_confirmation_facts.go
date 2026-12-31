package secvec

import "github.com/yaklang/minirehs/ragel"

// A chain confirmation is separate from the model opinion. It must
// record a local witness in the original interval and name the same
// family. A chain outside the segment is not a confirmation.
func (z *payloadIntervals) confirmChain(d PayloadDetection, family string) PayloadDetection {
	s := &z.seed.sum
	e := d.Evidence
	if z.plan == nil || family == "" || d.Prediction.AllowlistVetoed || d.Alert || d.Incomplete || s.inCodeFence ||
		s.dominantChainID < 0 || s.dominantChainID >= z.plan.chains || s.unfencedAtkScore < 1 ||
		payloadChainClass(&z.plan.ids, s.dominantChainID) != family || e.Localized ||
		e.ByteStart != s.span.Start || e.ByteEnd != s.span.End {
		return d
	}
	var ev ragel.IntervalDelivery
	ev.Index = e.Index
	ev.Span.Start, ev.Span.End = e.ByteStart, e.ByteEnd
	witness := locatePayload(ev, s.dominantChainID, s.needleRelFrom, s.needleRelTo, s.needleFromDecoded, s.inCodeFence)
	if !witness.Localized {
		return d
	}
	d.Source, d.Family, d.Evidence = PayloadFromChain, family, witness
	d.Alert, d.Review, d.ContextRequired = true, false, false
	d.Risk = max(d.Risk, s.unfencedAtkScore)
	return d
}
