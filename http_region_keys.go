//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// RegionScanner can transfer rolling keys to this EOF-only observer.
// Older scanners leave the slice empty and supply the complete RawSketch12.
type regionSketchKeys struct {
	keys           []uint32
	normalized     bool
	packedKeyBytes uint16
}

func registerRegionSketch(b *ragel.Builder, s *embedRulesSpec) {
	s.subs.regionGrams = b.RegisterTrackState("region_sketch_keys", true, func() ragel.TrackState { return &regionSketchKeys{} })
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

func (r *regionSketchKeys) Reset() {
	r.keys = r.keys[:0]
	r.normalized = false
	r.packedKeyBytes = 0
}

func (*regionSketchKeys) Step(*ragel.ActionCtx, byte) bool { return false }
func (*regionSketchKeys) OnEOF(*ragel.ActionCtx)           {}
func (*regionSketchKeys) EOFOnly() bool                    { return true }

func (*regionSketchKeys) RegionRawSketchLimit() int { return maxPendingRaw }

func (r *regionSketchKeys) DeferRegionRawSketch12(n int) []uint32 {
	if n < 5 || n > maxPendingRaw {
		return nil
	}
	if r.keys == nil {
		r.keys = make([]uint32, maxPendingRaw-2)
	}
	r.keys = r.keys[:n-2]
	return r.keys
}

// Both key formats share the same per-lane storage. Ranking slots copy
// only the selected view and preserve its byte count separately.
const maxPackedRegion = 4 * (maxPendingRaw - 2)

// projectViewSketch uses exactly one of raw and normalized. For large
// regions no rolling keys fit, so let the scanner stop hashing raw bytes
// as soon as the non-empty normalized view is irrevocable.
func (*regionSketchKeys) PreferRegionNormalizedSketch12(n int) bool { return n > maxPackedRegion }

func (r *regionSketchKeys) DeferRegionPackedSketch12(n int) []uint32 {
	// Older scanners offer packed words only for long raw regions.
	if n <= 256 {
		return nil
	}
	return r.DeferRegionCompactSketch12(ragel.TrackRaw, n)
}

func (r *regionSketchKeys) DeferRegionCompactSketch12(track ragel.TrackKind, n int) []uint32 {
	if n < 5 || n > maxPackedRegion {
		return nil
	}
	switch track {
	case ragel.TrackRaw:
	case ragel.TrackDecoded:
		// Raw EOF has completed. Replace only a transferred raw view.
		if r.normalized || n > r.rawKeyLen() {
			return nil
		}
	default:
		return nil
	}
	if r.keys == nil {
		r.keys = make([]uint32, maxPendingRaw-2)
	}
	r.keys = r.keys[:(n+3)/4]
	r.packedKeyBytes = uint16(n)
	r.normalized = track == ragel.TrackDecoded
	return r.keys
}

func (r *regionSketchKeys) rawKeyLen() int {
	if r.packedKeyBytes != 0 {
		return int(r.packedKeyBytes)
	}
	if len(r.keys) == 0 {
		return 0
	}
	return len(r.keys) + 2
}

// The payload spectrum selects a non-empty normalized view whenever
// present. Raw EOF has completed and no other observer owns these keys.
func (r *regionSketchKeys) DeferRegionNormSketch12(n int) []uint32 {
	if n < 3 || r.normalized || n > min(r.rawKeyLen(), cap(r.keys)+2) {
		return nil
	}
	r.keys = r.keys[:n-2]
	r.normalized = true
	r.packedKeyBytes = 0
	return r.keys
}

// These observers have idempotent, local resets. They cannot change
// between resets without a callback or an explicit state lookup.
func (*uriAuthTrackState) ReuseUnchangedRegionReset() bool        { return true }
func (*uriRedirTrackState) ReuseUnchangedRegionReset() bool       { return true }
func (*docContextTrackState) ReuseUnchangedRegionReset() bool     { return true }
func (*shortShellTailTrackState) ReuseUnchangedRegionReset() bool { return true }
