package projector

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// Wide is the independently committed last block of an unframed payload.
type Wide struct {
	Vector    [64]float32
	Status    ragel.GrammarStatus
	Available bool
}

func NormalizeWide(sample ragel.GramSample) Wide {
	if sample.Status != 0 {
		return Wide{Status: sample.Status}
	}
	dst := Wide{Vector: sample.Bins, Available: true}
	var sq float64
	for _, v := range dst.Vector {
		sq += float64(v * v)
	}
	if sq > 1e-12 {
		inv := float32(1 / math.Sqrt(sq))
		for i := range dst.Vector {
			dst.Vector[i] *= inv
		}
	}
	return dst
}
