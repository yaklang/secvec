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
	tr := ctx.Track()
	st := ctx.Stats()
	if !numericViewCandidate(ctx) && !numericTextCandidate(ctx) && !sqlFragmentCandidate(ctx) && !templateScalarCandidate(ctx) && !headerTransitionCandidate(ctx) && !assemblyCandidate(ctx) {
		entered &^= (1 << s.subs.docCtx) &^ accessed
	}
	// Gate EOF-only regexDef and configLog observers strictly in O(1)
	// before Minirehs invokes Go OnEOF or touches ctx.TrackBytes().
	if tr != ragel.TrackRaw && tr != ragel.TrackDecoded {
		entered &^= (1 << s.subs.regexDef) | (1 << s.subs.configLog)
	} else {
		dec := tr == ragel.TrackDecoded
		n := st.BytesTotal
		trim, mask, active := &st.RawTrim, &st.RawByteMask, &st.RawByteMask
		spaces, maxWS := st.Spaces, st.RawMaxWSRun
		if dec {
			if !st.HasDecoded || st.NormLen == 0 {
				entered &^= (1 << s.subs.regexDef) | (1 << s.subs.configLog)
			} else {
				n = st.NormLen
				trim, mask = &st.NormTrim, &st.NormByteMask
				active = &st.NormByteMask
				spaces, maxWS = st.NormSpaces, st.NormMaxWSRun
			}
		}
		if mask[0]|mask[1]|mask[2]|mask[3] != 0 {
			if entered&(1<<s.subs.regexDef) != 0 {
				if n < 4 || st.NullBytes != 0 || !st.HasAnyActiveByte(dec, &maskRegexRuleCand) || regexDemand(n, trim, mask, active) == 0 {
					entered &^= 1 << s.subs.regexDef
				}
			}
			if entered&(1<<s.subs.configLog) != 0 {
				keepLog := false
				if n >= 24 && st.NullBytes == 0 && st.HasAnyActiveByte(dec, &maskCfgLogCand) {
					need := logDemand(n, spaces, trim, mask, ctx.Flag(s.flags.logEscapedSpace))
					keepLog = need&^docGap != 0 || (need&docGap != 0 && possibleSpaceOverflowStats(n, maxWS))
				}
				if !keepLog {
					entered &^= 1 << s.subs.configLog
				}
			}
		}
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
	if tr == ragel.TrackRaw {
		if word := st.RawByteMask[1]; word != 0 && word&(1<<('\\'-64)) == 0 {
			entered &^= 1 << s.subs.shortShellTail
		}
	} else if tr == ragel.TrackDecoded {
		if word := st.NormByteMask[1]; word != 0 && word&(1<<('\\'-64)) == 0 {
			entered &^= 1 << s.subs.shortShellTail
		}
	} else {
		entered &^= 1 << s.subs.shortShellTail
	}
	return entered
}

// These observers have idempotent, local resets. They cannot change
// between resets without a callback or an explicit state lookup.
func (*uriAuthTrackState) ReuseUnchangedRegionReset() bool        { return true }
func (*uriRedirTrackState) ReuseUnchangedRegionReset() bool       { return true }
func (*docContextTrackState) ReuseUnchangedRegionReset() bool     { return true }
func (*shortShellTailTrackState) ReuseUnchangedRegionReset() bool { return true }
