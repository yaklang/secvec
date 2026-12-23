//go:build minirehs_regions

package triage

import (
	"strings"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/morpheme"
)

func (e *Engine) evaluateSingleTier(
	normMode string,
	rawBytes []byte,
	tier secvec.AblationTier,
	mws *morpheme.Workspace,
) (secvec.MorphemeDecisionOutcome, error) {
	// When input is a full HTTP wire message (e.g. starts with GET/POST/PUT/DELETE ... HTTP/1.),
	// use ExperimentalMorphemeEngine's full HTTPDetector ShadowResultInto path; otherwise use
	// direct parameter/payload evaluation so unframed `-mode query -input "1%c2%85OR%c2%851=1"` works seamlessly.
	if normMode == "http" && looksLikeHTTPWireRequest(rawBytes) {
		expEng, err := secvec.NewExperimentalMorphemeEngine(e.sidecarModel)
		if err == nil {
			framed, fErr := secvec.FrameModeBytes("http", string(rawBytes))
			if fErr == nil {
				return expEng.EvaluateInto("http", framed, tier, morpheme.RouteHybridBC, mws, nil)
			}
		}
	}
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

func looksLikeHTTPWireRequest(b []byte) bool {
	s := string(b)
	if len(s) > 128 {
		s = s[:128]
	}
	return strings.Contains(s, " HTTP/1.") || strings.Contains(s, " HTTP/2")
}
