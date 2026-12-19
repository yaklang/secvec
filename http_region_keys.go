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

// Use the same per-lane storage for both formats. Short candidates
// retain ordinary keys because their spectrum may outlive this lane.
const maxPackedRegion = 4 * (maxPendingRaw - 2)

// projectViewSketch uses exactly one of raw and normalized. For large
// regions no rolling keys fit, so let the scanner stop hashing raw bytes
// as soon as the non-empty normalized view is irrevocable.
func (*regionSketchKeys) PreferRegionNormalizedSketch12(n int) bool { return n > maxPackedRegion }

func (r *regionSketchKeys) DeferRegionPackedSketch12(n int) []uint32 {
	if n <= 256 || n > maxPackedRegion {
		return nil
	}
	if r.keys == nil {
		r.keys = make([]uint32, maxPendingRaw-2)
	}
	r.keys = r.keys[:(n+3)/4]
	r.packedKeyBytes = uint16(n)
	return r.keys
}

// The payload spectrum selects a non-empty normalized view whenever
// present. Raw EOF has completed and no other observer owns these keys.
func (r *regionSketchKeys) DeferRegionNormSketch12(n int) []uint32 {
	limit := len(r.keys) + 2
	if r.packedKeyBytes != 0 {
		limit = min(int(r.packedKeyBytes), cap(r.keys)+2)
	}
	if n < 3 || n > limit {
		return nil
	}
	r.keys = r.keys[:n-2]
	r.normalized = true
	r.packedKeyBytes = 0
	return r.keys
}
