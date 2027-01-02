package projector

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// MarkupMoments returns the adjacent fraction, mean distance and standard
// deviation of markup relations. Distances use the processed view length.
func MarkupMoments(d ragel.MarkupDistance, processed uint32) (v [3]float32) {
	if d.Count == 0 {
		return v
	}
	c := float64(d.Count)
	mean := float64(d.Sum) / c
	variance := max(0, float64(d.Squares)/c-mean*mean)
	v[0] = float32(d.Adjacent) / float32(d.Count)
	if processed != 0 {
		v[1] = min(1, float32(mean)/float32(processed))
		v[2] = min(1, float32(math.Sqrt(variance))/float32(processed))
	}
	return v
}
