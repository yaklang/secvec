package projector

import "github.com/yaklang/minirehs/ragel"

// SourceDistribution keeps the original spelling's statistical features
// separate from the bounded representation used for local syntax.
func SourceDistribution(source ragel.RunResult) (length, entropy float32) {
	return Length(source.Width), Ratio(source.Entropy / 8)
}
