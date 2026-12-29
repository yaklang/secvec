//go:build minirehs_regions

package secvec_tests

// The same isolated 94ab1ff / 1436989 extraction as payloadMorphology,
// this time for the previously unmatched slots. Anchors are the original
// slot vectors, including those whose original spelling was a pair or
// whose final spelling had already turned '+' into a space.
var remainingRaw = map[slotRef]map[int]float32{
	{"separators", 0}: {
		1: 0.3, 6: 0, 8: 0.24999267, 9: 0.31520507, 11: 0.14285715,
		12: 0.14285715, 15: 0.46666667, 23: 0, 40: 0.5, 41: 1,
		45: 1, 46: 1, 47: 0.5, 48: 0.30499715, 51: -0.22874786,
		53: -0.533745, 55: -0.22874786, 56: -0.6099943, 57: 0.30499715, 58: -0.22874786,
		59: 0,
	},
	{"separators", 1}: {
		1: 0.31111112, 6: 0, 11: 0.11111111, 12: 0.11111111, 40: 0.75,
		41: 1, 47: 0.75, 48: 0.08006407, 49: -0.3202563, 51: 0.24019222,
		52: 0.08006407, 54: 0, 55: -0.5604485, 56: 0.3202563, 58: -0.6405126,
		59: 0,
	},
	{"separators", 7}: {
		1: 0.3, 6: 0, 11: 0.14285715, 12: 0.14285715, 40: 0.5,
		41: 1, 47: 0.5, 48: 0.30499715, 51: -0.22874786, 52: 0,
		53: -0.533745, 55: -0.22874786, 56: -0.6099943, 57: 0.30499715, 58: -0.22874786,
	},
	{"layers", 0}: {
		1: 0.315, 6: 0, 11: 0.1, 12: 0.1, 40: 0.8333333,
		41: 1, 47: 0.8333333, 48: 0.36719403, 50: -0.18359701, 51: 0,
		53: -0.73438805, 55: 0.24479602, 56: 0.12239801, 57: -0.42839304, 58: 0,
		59: -0.18359701,
	},
	{"layers", 2}: {48: 0.40406102, 51: -0.80812204, 53: -0.30304575, 54: 0.30304575, 57: 0},
	{"mixed", 2}: {
		48: 0, 49: -0.04652421, 50: 0.55829054, 51: 0.23262106, 52: 0.18609685,
		53: 0.23262106, 54: 0.46524212, 55: 0.13957264, 56: 0.04652421, 57: 0.5117663,
		58: 0.09304842, 59: -0.18609685,
	},
	{"article", 1}: {41: 0.7173913, 45: 1, 46: 1, 47: 1},
}

// One form transform of the item in layers. One percent escape remains.
var onceDecoded = map[int]float32{
	0: 0.28, 8: 0.16666177, 9: 0.19812031, 11: 0.33333334, 12: 0.33333334,
	15: 0.7, 16: 1, 17: 0.45, 44: 0, 45: 0,
	46: 0, 47: 0, 57: 0, 59: 1,
}

// Same byte and ordering convention as frozenRawDigest. Includes the five
// form views and the decoded JSON string, separately from their raw fields.
const frozenBoundaryDigest = "f9b9911d70e15ebbe12cc274f3fabdde86a302234a57d77184dfcaf36cf5b1dd"
