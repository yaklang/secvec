//go:build minirehs_regions && !secvec_training

package secvec

// Only training builds can collect all N vectors. The compiler removes
// the empty hook in serving builds.
type httpFeatureAudit struct{}

func (httpFeatureAudit) field(*HTTPRegionWorkspace, int, *PVec2x, *segmentSummary) {}
