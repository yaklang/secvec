package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

const maxHTTPFastScalarBytes = fieldplan.MaxScalarWidth

func finishFactSketch(dst *[SketchDimCount]float32, sketch [SketchDimCount]int16, n int) {
	projector.FinishSketch(dst, sketch, n)
}
