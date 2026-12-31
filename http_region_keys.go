//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
)

const maxPackedRegion = 4 * (maxPendingRaw - 2)

type deferredSketch = ragel.DeferredSketch12

func registerRegionSketch(b *ragel.Builder, s *embedRulesSpec) {
	if err := cookieplan.DeclareDerived(b); err != nil {
		panic(err)
	}
	s.subs.regionGrams = b.RegisterTrackState("region_sketch_keys", true, func() ragel.TrackState { return ragel.NewSketchBuffer12(maxPendingRaw) })
	if g, ok := any(b).(interface {
		SetRegionEOFFilter(func(*ragel.ActionCtx, uint64, uint64) uint64)
	}); ok {
		g.SetRegionEOFFilter(s.regionEOF)
	}
}

func registerRegionEOFGuards(b *ragel.Builder, s *embedRulesSpec) {
	b.SetSubMachineEOFGuard(s.subs.regionGrams, ragel.SubEOFGuard{NeverEOF: true})
	b.SetSubMachineEOFGuard(s.subs.shortShellTail, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{s.flags.shortShellTailCand},
	})
	b.SetSubMachineEOFGuard(s.subs.uriRedir, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{s.flags.urlAuthCue, s.flags.openRedirHint},
	})
	b.SetSubMachineEOFGuard(s.subs.uriAuth, ragel.SubEOFGuard{
		RequireReg:    s.regs.uriAuthorityEnd,
		HasRequireReg: true,
		OrAccessed:    true,
	})
	const docCandM0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') |
		(1 << '\'') | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') | (1 << '(') |
		(1 << '*') | (1 << '/') | (1 << ':') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '!')
	const docCandM1 = (1 << ('@' - 64)) | (1 << ('{' - 64)) | (1 << ('^' - 64)) | (1 << ('`' - 64))
	b.SetSubMachineEOFGuard(s.subs.docCtx, ragel.SubEOFGuard{
		RequireByteMask:      [4]uint64{docCandM0, docCandM1, ^uint64(0), ^uint64(0)},
		HasByteMask:          true,
		AllowOnDecodedEscape: true,
		AllowWrapByte:        '_',
		AllowWrapMinLen:      9,
		RequireMinLen:        3,
		SkipTracks:           1 << ragel.TrackBase64,
		OrAccessed:           true,
	})
}

// These observers depend only on events committed before sub-machine
// finalization. An earlier OnEOF never creates the redirect cues or opens a
// document window. Leave every other observer in its original order.
func (s *embedRulesSpec) regionEOF(ctx *ragel.ActionCtx, entered, accessed uint64) uint64 {
	// The gram receiver has no EOF work. Document windows can only be
	// opened by actions that looked up the state on this track.
	entered &^= 1 << s.subs.regionGrams
	if entered == 0 {
		return 0
	}
	if docBit := (uint64(1) << s.subs.docCtx) &^ accessed; entered&docBit != 0 {
		tr := ctx.Track()
		n := ctx.TrackLen()
		if n < 3 || tr == ragel.TrackBase64 {
			entered &^= docBit
		} else {
			st := ctx.Stats()
			m := &st.RawByteMask
			if tr == ragel.TrackDecoded {
				m = &st.NormByteMask
			}
			const docCandM0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') |
				(1 << '\'') | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') | (1 << '(') |
				(1 << '*') | (1 << '/') | (1 << ':') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '!')
			const docCandM1 = (1 << ('@' - 64)) | (1 << ('{' - 64)) | (1 << ('^' - 64)) | (1 << ('`' - 64))
			mayDoc := (m[0]&docCandM0) != 0 || (m[1]&docCandM1) != 0 || (m[2]|m[3]) != 0 ||
				(tr == ragel.TrackDecoded && (st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0)) ||
				(n >= 9 && n <= maxNumericView && m[1]&(1<<('_'-64)) != 0 &&
					((tr == ragel.TrackRaw && st.RawTrim.FirstByte == '_' && st.RawTrim.LastByte == '_') ||
						(tr == ragel.TrackDecoded && st.NormTrim.FirstByte == '_' && st.NormTrim.LastByte == '_')))
			if !mayDoc ||
				(!numericViewCandidate(ctx) && !numericTextCandidate(ctx) && !sqlFragmentCandidate(ctx, s.flags.sqlQuotedNameSOI) && !templateScalarCandidate(ctx) && !headerTransitionCandidate(ctx) && !assemblyCandidate(ctx)) {
				entered &^= docBit
			}
		}
	}
	// Gate EOF-only regexDef and configLog observers strictly in O(1)
	// before Minirehs invokes Go OnEOF.
	docMask := (uint64(1) << s.subs.regexDef) | (uint64(1) << s.subs.configLog)
	if entered&docMask != 0 {
		tr := ctx.Track()
		st := ctx.Stats()
		if tr != ragel.TrackRaw && tr != ragel.TrackDecoded {
			entered &^= docMask
		} else {
			dec := tr == ragel.TrackDecoded
			n := st.BytesTotal
			trim, mask, active := &st.RawTrim, &st.RawByteMask, &st.RawByteMask
			spaces, maxWS := st.Spaces, st.RawMaxWSRun
			if dec {
				if !st.HasDecoded || st.NormLen == 0 {
					entered &^= docMask
				} else {
					n = st.NormLen
					trim, mask = &st.NormTrim, &st.NormByteMask
					active = &st.NormByteMask
					spaces, maxWS = st.NormSpaces, st.NormMaxWSRun
				}
			}
			if entered&docMask != 0 && mask[0]|mask[1]|mask[2]|mask[3] != 0 {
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
	}
	// A first separator can be in the register with no callback. Later
	// separators and the callback-only implementation access the state.
	if entered&(1<<s.subs.uriAuth) != 0 && ctx.Reg(s.regs.uriAuthorityEnd) == 0 && accessed&(1<<s.subs.uriAuth) == 0 {
		entered &^= 1 << s.subs.uriAuth
	}
	if entered&(1<<s.subs.uriRedir) != 0 && !ctx.Flag(s.flags.urlAuthCue) && !ctx.Flag(s.flags.openRedirHint) {
		entered &^= 1 << s.subs.uriRedir
	}
	// Short shell tail only runs when the pure-C99 escaped-newline suffix DFA accepted.
	if entered&(1<<s.subs.shortShellTail) != 0 && !ctx.HasFlag(s.flags.shortShellTailCand) {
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
