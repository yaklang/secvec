//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Use the same ranking function for subscribed neutral prefixes and
// screened fields. Only the caller's deferred keys may be consumed.
func rankFieldPrefix(r *HTTPRegionRanker, v *PVec2x, score float32, st *ragel.StreamStats, pending *pendingSpectrum) float32 {
	if r == nil || len(r.trees) == 0 {
		return score
	}
	if pending == nil || pending.n == 0 {
		return r.rank(v[:88], score)
	}
	if p, ok := r.tryBandRank(v[:88], true); ok {
		return regionPriority(p, score)
	}
	if !r.canDeferSpectrum(v[:88]) {
		pending.finish(v, st)
	}
	return regionPriority(r.fullProbability(v[:88]), score)
}
