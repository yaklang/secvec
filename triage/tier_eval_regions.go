//go:build minirehs_regions

package triage

import (
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/morpheme"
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
