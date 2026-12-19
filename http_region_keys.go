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
