package secvec_tests

// The expected coordinate comes from the published saturation curve;
// it must not call the implementation under test.
func expectedStructureCount(n uint16) float32 {
	x := float32(n)
	return x / (x + 2)
}
