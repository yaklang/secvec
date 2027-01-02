package secvec

// Query only the committed byte-class bitset.
func maskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
}
