//go:build !minirehs_regions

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
	return secvec.EvaluatePayloadMorphemeTier(
		e.payloadModel,
		e.sidecarModel,
		rawBytes,
		normMode,
		tier,
		morpheme.RouteHybridBC,
		mws,
	)
}
