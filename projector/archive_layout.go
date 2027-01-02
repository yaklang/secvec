package projector

import "github.com/yaklang/minirehs/ragel"

// ArchiveAnomaly combines committed header coordinates. A directory
// trailer refers to the first directory entry and the last trailer wins.
// Partial headers or names extending beyond the view prove nothing.
func ArchiveAnomaly(f ragel.BinaryLayoutFacts) bool {
	if f.Labels&1 != 0 && f.Labels&6 != 0 {
		return true
	}
	if f.Width >= 263 && f.Exact && f.Samples[0] && f.Samples[1] {
		return true
	}
	if f.Width < 30 {
		return false
	}
	local, central, trailer := f.Rows[0], f.Rows[1], f.Rows[2]
	return f.InRange || local.Overlap || trailer.Count != 0 && (central.Count != 0 && (trailer.LastOffset != central.First || trailer.LastCount != central.Count) ||
		local.Count != 0 && trailer.LastCount != local.Count)
}
