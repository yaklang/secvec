//go:build minirehs_regions && !secvec_training

package secvec

import "github.com/yaklang/minirehs/ragel"

// Only training builds can collect all N vectors. The compiler removes
// the empty hook in serving builds.
type httpFeatureAudit struct{}

func (httpFeatureAudit) contentMin() int { return 0 }

func (httpFeatureAudit) fieldOutput(*HTTPRegionWorkspace, int, ragel.RegionOutput, *PVec2x, *ragel.StreamStats, *segmentSummary) {
}

func (httpFeatureAudit) sparseField(*HTTPRegionWorkspace, int, int, uint8, float32, float32, float32) {
}
