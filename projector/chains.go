package projector

import "github.com/yaklang/minirehs/ragel"

// ActiveChainMask is a union of possible witnesses, including partially
// matched chains. Scoring and evidence still use each track independently.
func ActiveChainMask(a *ragel.ActionFacts, hasDec, hasB64 bool) uint64 {
	m := a.ActiveChains(ragel.TrackRaw)
	if hasDec {
		m |= a.ActiveChains(ragel.TrackDecoded)
	}
	if hasB64 {
		m |= a.ActiveChains(ragel.TrackBase64)
	}
	return m
}
