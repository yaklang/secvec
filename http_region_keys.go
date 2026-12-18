//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// RegionScanner can transfer rolling keys to this EOF-only observer.
// Older scanners leave the slice empty and supply the complete RawSketch12.
type regionSketchKeys struct {
	keys       []uint32
	normalized bool
}

func registerRegionSketch(b *ragel.Builder, s *embedRulesSpec) {
	s.subs.regionGrams = b.RegisterTrackState("region_sketch_keys", true, func() ragel.TrackState { return &regionSketchKeys{} })
}

func (r *regionSketchKeys) Reset() {
	r.keys = r.keys[:0]
	r.normalized = false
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

// The payload spectrum selects a non-empty normalized view whenever
// present. Raw EOF has completed and no other observer owns these keys.
func (r *regionSketchKeys) DeferRegionNormSketch12(n int) []uint32 {
	if n < 3 || n-2 > len(r.keys) {
		return nil
	}
	r.keys = r.keys[:n-2]
	r.normalized = true
	return r.keys
}
