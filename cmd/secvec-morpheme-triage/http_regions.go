//go:build minirehs_regions

package main

import "github.com/yaklang/secvec"

// Take the native verdict and the admitted wire fields from one HTTP
// scan. A field projection never supplies the request decision here.
func httpBaseline(raw []byte) (BaselineVerdict, []secvec.MorphemeHTTPField) {
	base := BaselineVerdict{Surface: "http_detector"}
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		base.Incomplete, base.Review, base.Error = true, true, err.Error()
		return base, nil
	}
	out, sh, fields, err := e.TraceHTTPInto(raw, nil)
	if err != nil {
		base.Incomplete, base.Review, base.Error = true, true, err.Error()
		return base, nil
	}
	base.Alert, base.Review, base.Incomplete = out.Alert, out.Review, !out.Coverage.Complete
	base.Family, base.Source, base.Risk = out.Family, out.Attribution, float32(out.RiskScore)
	base.ModelIsAttack, base.ShadowAction = sh.RequestHit, string(sh.Action)
	if out.Evidence.Localized {
		base.Evidence = &[2]int{out.Evidence.Start, out.Evidence.End}
	}
	return base, fields
}
