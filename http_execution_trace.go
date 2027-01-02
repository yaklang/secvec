//go:build minirehs_regions

package secvec

// forcedDifferences subtracts evidence on the same field only. An
// unrelated field cannot explain a missing lamp on this one.
func forcedDifferences(normal, forced []islandDiagFieldEntry) (dark LampMask) {
	for i := range forced {
		missing := forced[i].yieldMask
		if i < len(normal) {
			missing &^= normal[i].litMask
		}
		dark |= missing
	}
	return dark
}
