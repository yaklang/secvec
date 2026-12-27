//go:build minirehs_regions

package triage

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func (e *Engine) evaluateSingleTier(
	normMode string,
	rawBytes []byte,
	tier secvec.AblationTier,
	mws *morpheme.Workspace,
) (secvec.MorphemeDecisionOutcome, error) {
	eng, err := secvec.NewExperimentalMorphemeEngine(e.sidecarModel)
	if err != nil {
		return secvec.MorphemeDecisionOutcome{}, err
	}
	if normMode != "http" && normMode != "payload" {
		rawBytes, err = secvec.FrameModeBytes(normMode, string(rawBytes))
		if err != nil {
			return secvec.MorphemeDecisionOutcome{}, err
		}
	}
	return eng.EvaluateInto(normMode, rawBytes, tier, morpheme.RouteHybridBC, mws, nil)
}

func (e *Engine) inspectHTTP(raw []byte) (BaselineVerdict, []secvec.MorphemeHTTPField, error) {
	eng, err := secvec.NewExperimentalMorphemeEngine(e.sidecarModel)
	if err != nil {
		return BaselineVerdict{}, nil, err
	}
	r, sh, fields, err := eng.TraceHTTPInto(raw, nil)
	return BaselineVerdict{
		Alert: r.Alert, Review: r.Review, ShadowAction: string(sh.Action),
		Incomplete: !r.Coverage.Complete, ShadowIncomplete: sh.Status&secvec.HTTPStatusIncomplete != 0,
		Family: r.Family, Risk: float32(r.RiskScore), Source: "native_http_" + r.Attribution, ModelIsAttack: sh.RequestHit,
	}, fields, err
}
