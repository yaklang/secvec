package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

const maxHTTPFastScalarBytes = fieldplan.MaxScalarWidth

func projectFactScalar(stats ragel.Rollup, kind scalarKind, boolean bool) (PVec2x, bool) {
	return projector.Scalar(stats, kind, boolean, false)
}
func finishFactSketch(dst *[SketchDimCount]float32, sketch [SketchDimCount]int16, n int) {
	projector.FinishSketch(dst, sketch, n)
}
