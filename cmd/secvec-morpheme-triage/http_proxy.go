//go:build !minirehs_regions

package main

import "github.com/yaklang/secvec"

// The untagged CLI can only compare intact field values with the payload
// model. This proxy must never be presented as an HTTPDetector verdict.
func httpBaseline(raw []byte) (BaselineVerdict, []secvec.MorphemeHTTPField) {
	fields := secvec.DissectMorphemeFields(raw)
	best := -1
	var base BaselineVerdict
	for i, f := range fields {
		r := payloadBaseline(f.Raw)
		if best < 0 || r.Alert && !base.Alert || r.Alert == base.Alert && r.Risk > base.Risk {
			best, base = i, r
		}
	}
	if best >= 0 && base.Alert {
		fields[best].Attributed = true
	}
	base.Surface = "field_proxy"
	base.Evidence = nil
	return base, fields
}
