//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// RegionScanner can transfer rolling keys to this EOF-only observer.
// Older scanners leave n zero and supply the complete RawSketch12.
type regionSketchKeys struct {
	keys *rollingGramKeys
	n    uint8
}

func registerRegionSketch(b *ragel.Builder, s *embedRulesSpec) {
	s.subs.regionGrams = b.RegisterTrackState("region_sketch_keys", true, func() ragel.TrackState { return &regionSketchKeys{} })
}

func (r *regionSketchKeys) Reset()                         { r.n = 0 }
func (*regionSketchKeys) Step(*ragel.ActionCtx, byte) bool { return false }
func (*regionSketchKeys) OnEOF(*ragel.ActionCtx)           {}
func (*regionSketchKeys) EOFOnly() bool                    { return true }

func (r *regionSketchKeys) DeferRegionRawSketch12(n int) []uint32 {
	if n < 5 || n > maxPendingRaw {
		return nil
	}
	if r.keys == nil {
		r.keys = new(rollingGramKeys)
	}
	r.n = uint8(n - 2)
	return r.keys[:r.n]
}
