//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

const maxPackedRegion = 4 * (maxPendingRaw - 2)

type deferredSketch = ragel.DeferredSketch12

func registerRegionSketch(b *ragel.Builder, s *embedRulesSpec) {
	s.subs.regionGrams = b.RegisterTrackState("region_sketch_keys", true, func() ragel.TrackState { return ragel.NewSketchBuffer12(maxPendingRaw) })
	if g, ok := any(b).(interface {
		SetRegionEOFFilter(func(*ragel.ActionCtx, uint64, uint64) uint64)
	}); ok {
		g.SetRegionEOFFilter(s.regionEOF)
	}
}

// These observers depend only on events committed before sub-machine
// finalization. An earlier OnEOF never creates the redirect cues or opens a
// document window. Leave every other observer in its original order.
func (s *embedRulesSpec) regionEOF(ctx *ragel.ActionCtx, entered, accessed uint64) uint64 {
	// The gram receiver has no EOF work. Document windows can only be
	// opened by actions that looked up the state on this track.
	entered &^= 1 << s.subs.regionGrams
	if !numericViewCandidate(ctx) && !numericTextCandidate(ctx) && !sqlFragmentCandidate(ctx) && !templateScalarCandidate(ctx) && !headerTransitionCandidate(ctx) && !assemblyCandidate(ctx) {
		entered &^= (1 << s.subs.docCtx) &^ accessed
	}
	// A first separator can be in the register with no callback. Later
	// separators and the callback-only implementation access the state.
	if ctx.Reg(s.regs.uriAuthorityEnd) == 0 && accessed&(1<<s.subs.uriAuth) == 0 {
		entered &^= 1 << s.subs.uriAuth
	}
	if !ctx.Flag(s.flags.urlAuthCue) && !ctx.Flag(s.flags.openRedirHint) {
		entered &^= 1 << s.subs.uriRedir
	}
	// The short shell suffix always contains a literal backslash.
	// An empty mask word may mean morphology was unavailable.
	if ctx.Track() == ragel.TrackRaw {
		if word := ctx.Stats().RawByteMask[1]; word != 0 && word&(1<<('\\'-64)) == 0 {
			entered &^= 1 << s.subs.shortShellTail
		}
	} else if ctx.Track() == ragel.TrackDecoded {
		if word := ctx.Stats().NormByteMask[1]; word != 0 && word&(1<<('\\'-64)) == 0 {
			entered &^= 1 << s.subs.shortShellTail
		}
	}
	return entered
}

// These observers have idempotent, local resets. They cannot change
// between resets without a callback or an explicit state lookup.
func (*uriAuthTrackState) ReuseUnchangedRegionReset() bool        { return true }
func (*uriRedirTrackState) ReuseUnchangedRegionReset() bool       { return true }
func (*docContextTrackState) ReuseUnchangedRegionReset() bool     { return true }
func (*shortShellTailTrackState) ReuseUnchangedRegionReset() bool { return true }
