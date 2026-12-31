package projector

import "github.com/yaklang/minirehs/ragel"

// SourceDistribution keeps the original spelling's statistical features
// separate from the bounded representation used for local syntax.
func SourceDistribution(source ragel.RunResult) (length, entropy float32) {
	return Length(source.Width), Ratio(source.Entropy / 8)
}

// RestoreDistribution applies measured full-source moments to a public
// embedding. The chosen model window and its coverage remain independent.
// Missing coordinates or a sampled view never grant whole-source coverage.
func RestoreDistribution(v *[128]float32, s ragel.ActionSpelling) {
	if v == nil || !s.SourceMeasured {
		return
	}
	v[DimPayloadLenLog], v[DimShannonEntropy] = SourceDistribution(ragel.RunResult{Width: s.SourceWidth, Entropy: s.SourceEntropy})
}
