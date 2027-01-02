//go:build minirehs_regions

package secvec_tests

// One URL unescape per derived spelling, without treating '+' as space.
// A second encoded layer still contributes to that spelling's own d16/17.
var fieldMorphology = map[slotRef]struct{ raw, decoded map[int]float32 }{
	{"peer", 1}: {
		raw:     map[int]float32{1: 0.19444445},
		decoded: map[int]float32{1: 0.2, 5: 0.88},
	},
	{"mixed", 0}: {
		raw: map[int]float32{6: 0, 16: 0.45, 17: 0.45},
	},
	{"mixed", 1}: {
		raw: map[int]float32{6: 0, 16: 0.25, 17: 0.45},
	},
	{"residual", 0}: {
		raw: map[int]float32{6: 0, 16: 0.32142857, 17: 0.45},
	},
	{"residual", 1}: {
		raw:     map[int]float32{6: 0, 16: 0.5294118, 17: 0.9},
		decoded: map[int]float32{6: 0, 16: 0.34615386, 17: 0.45},
	},
	{"residual", 2}: {
		raw:     map[int]float32{6: 0, 16: 0.5294118, 17: 0.9},
		decoded: map[int]float32{6: 0, 16: 0.34615386, 17: 0.45},
	},
	{"article", 0}: {
		raw: map[int]float32{6: 0},
	},
}

func init() {
	for ref, x := range fieldMorphology {
		v, ok := spellings[ref]
		if !ok || len(x.decoded) > 0 && v.width == 0 {
			panic("unbound HTTP spelling")
		}
		v.raw = extendRaw(v.raw, x.raw)
		v.decoded = extendRaw(v.decoded, x.decoded)
		spellings[ref] = v
	}
}

// SHA-256 of sorted ID, NUL, then little-endian float32 bits for each
// isolated spelling from the offline oracle. The prefix lock is separate
// so adding new coordinates cannot conceal a change to the original ones.
const frozenPrefixDigest = "8398942ee5bdf37e7095ad03845ac50f3cae3ea7799228526d3867df3ab4adda"
const frozenRawDigest = "0fe2073ede0129320633596a026db98d515da161e6110f19a3a55855e656a65b"
