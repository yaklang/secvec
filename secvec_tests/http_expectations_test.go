package secvec_tests

import "github.com/yaklang/secvec"

// These values are compatibility expectations, deliberately independent of
// implementation constants and the internal region indexing function.
const (
	expectedOverflowFields    = 64
	expectedOverflowBytes     = 8192
	expectedOverflowKeep      = 3
	expectedRegionDecodeLimit = 8192
	expectedUnfoldLimit       = 8192
)

func expectedLocationIndex(loc secvec.ParamLocation) int {
	for i, candidate := range [...]secvec.ParamLocation{secvec.LocPath, secvec.LocQuery, secvec.LocBody, secvec.LocHeader, secvec.LocCookie} {
		if loc == candidate {
			return i
		}
	}
	panic("unexpected parameter location")
}
