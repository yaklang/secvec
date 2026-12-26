//go:build !minirehs_regions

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

	// Without minirehs_regions an HTTP result is only a field proxy.
	// Never attribute an alert to the whole wire or synthesize a shadow block.
	mode, raw, route := normMode, rawBytes, morpheme.RouteHybridBC
	out := secvec.MorphemeDecisionOutcome{Tier: tier, Route: route, Mode: mode}
	var fields []secvec.MorphemeHTTPField
	if mode != "http" {
		pd, err := e.payloadModel.DetectPayload(raw)
		if err != nil {
			return out, err
		}
		out.HasSecuritySignal = pd.Alert || pd.Review || pd.Risk >= 0.45
		out.ModelAttack = pd.Prediction.IsAttack
		out.DetectorAlert, out.Review, out.Incomplete = pd.Alert, pd.Review, pd.Incomplete
		out.RawStart, out.RawEnd = pd.Evidence.ByteStart, pd.Evidence.ByteEnd
		out.HasProvenSpan = pd.Alert && pd.Evidence.Localized && out.RawStart >= 0 && out.RawEnd > out.RawStart && out.RawEnd <= len(raw)
		out.Family, out.RiskScore, out.Basis = pd.Family, float64(pd.Risk), "native_payload_"+string(pd.Source)
		// There is no Shadow policy for bare payloads. Only the separately
		// named simulation can use an independently localized witness.
		out.SimulatedWAFBlock = out.HasProvenSpan && !pd.ContextRequired && !pd.Incomplete && !pd.Review
	} else {
		var err error
		fields, err = e.proxyHTTP(raw, &out)
		if err != nil {
			return out, err
		}
	}
	if !out.HasProvenSpan {
		out.RawStart, out.RawEnd = 0, 0
	}
	if tier == secvec.AblationB0Baseline {
		return out, nil
	}
	if mws == nil {
		mws = morpheme.NewWorkspace()
	}
	cfg := morpheme.DefaultConfig()
	cfg.Route, cfg.EnableDerivedView = route, tier >= secvec.AblationB2BoundaryEvidence
	observe := func(value []byte, v morpheme.Semantic128) {
		out.HasSecuritySignal = out.HasSecuritySignal || ablationSignal(mws, &v, tier)
		if tier >= secvec.AblationB6LearnedModel && e.sidecarModel != nil && !mws.Status.IsIncomplete() {
			var p2 *secvec.PVec2x
			if e.sidecarModel.Rep == secvec.RepFusedPVec2x256 || e.sidecarModel.Rep == secvec.RepFusedCore {
				legacy := secvec.EmbedPayload2x(value)
				p2 = &legacy
			}
			p := e.sidecarModel.PredictVector(secvec.ExtractMorphemeRepresentation(e.sidecarModel.Rep, v, p2))
			out.ModelAttack = out.ModelAttack || p.IsAttack
			out.HasSecuritySignal = out.HasSecuritySignal || p.IsAttack
		}
	}
	if mode != "http" {
		switch mode {
		case "query":
			cfg.Mode = morpheme.ModeQuery
		case "form":
			cfg.Mode = morpheme.ModeForm
		case "json":
			cfg.Mode = morpheme.ModeJSON
		}
		cfg.DeclaredOnly = mode != "payload"
		mws.Scan(raw, cfg)
		out.SidecarVec, out.MorphemeStatus = mws.ProjectVector(), mws.Status
		observe(raw, out.SidecarVec)
	} else {
		out.MorphemeStatus = morpheme.StatusComplete
		var vectors []morpheme.Semantic128
		for _, f := range fields {
			f.ScanInto(mws, cfg)
			v := mws.ProjectVector()
			observe(f.Raw, v)
			vectors = append(vectors, v)
			out.MorphemeStatus |= mws.Status
		}
		if out.MorphemeStatus.IsIncomplete() {
			out.MorphemeStatus &^= morpheme.StatusComplete
		}
		out.SidecarVec = secvec.PoolFieldMorphemeVectors(vectors)
	}
	if out.MorphemeStatus.HasOverflow() {
		out.Incomplete, out.Review = true, true
		out.DetectorAlert, out.ShadowWouldBlock, out.SimulatedWAFBlock = false, false, false
		out.HasProvenSpan, out.RawStart, out.RawEnd = false, 0, 0
		out.Basis = "morpheme_budget"
	}
	return out, nil
}

// secvec.Ablations describe evidence available by a layer. They cannot feed
// synthetic classifications back into the native shadow policy.
func ablationSignal(w *morpheme.Workspace, v *morpheme.Semantic128, tier secvec.AblationTier) bool {
	if v[morpheme.DimMixedScriptToken] > 0 || v[morpheme.DimControlInvalidFrac] > 0 {
		return true
	}
	if tier >= secvec.AblationB2BoundaryEvidence && (v[morpheme.DimBoundNumIdentZeroGap] > 0 || v[morpheme.DimBoundControlZWSP] > 0 || v[morpheme.DimBoundCommentRate] > 0 || v[morpheme.DimBoundDecodeLayerDelta] > 0) {
		return true
	}
	if tier >= secvec.AblationB3CompositeAtoms && (v[morpheme.DimCompPipelineChain] > 0 || v[morpheme.DimCompPredicateFragment] > 0 || v[morpheme.DimCompSubshellTemplate] > 0) {
		return true
	}
	if tier >= secvec.AblationB4PartialASTRelation && (w.EffectiveFragments().Has(morpheme.FragLeftOpenFragment) || w.EffectiveFragments().Has(morpheme.FragDetachedAttribute)) {
		return true
	}
	return tier >= secvec.AblationB5SemanticVector && v[morpheme.DimIslandMaxSalience] > 0 && v[morpheme.DimTruthConstantTrue] > 0
}

// A proxy cannot claim request-level spans or a native policy decision.
func (e *Engine) proxyHTTP(raw []byte, out *secvec.MorphemeDecisionOutcome) ([]secvec.MorphemeHTTPField, error) {
	fields := secvec.DissectMorphemeFields(raw)
	out.Basis = "field_proxy"
	winner := -1
	for i, f := range fields {
		pd, err := e.payloadModel.DetectPayload(f.Raw)
		if err != nil {
			return nil, err
		}
		out.Review = out.Review || pd.Review
		out.Incomplete = out.Incomplete || pd.Incomplete
		out.HasSecuritySignal = out.HasSecuritySignal || pd.Alert || pd.Review || pd.Risk >= .45
		out.ModelAttack = out.ModelAttack || pd.Prediction.IsAttack
		if (pd.Alert && !out.DetectorAlert) || (pd.Alert == out.DetectorAlert && float64(pd.Risk) > out.RiskScore) {
			winner = i
			out.DetectorAlert, out.Family, out.RiskScore = pd.Alert, pd.Family, float64(pd.Risk)
		}
	}
	if winner >= 0 && out.DetectorAlert {
		fields[winner].Attributed = true
	}
	return fields, nil
}

func (e *Engine) inspectHTTP(raw []byte) (BaselineVerdict, []secvec.MorphemeHTTPField, error) {
	var out secvec.MorphemeDecisionOutcome
	fields, err := e.proxyHTTP(raw, &out)
	return BaselineVerdict{
		Alert: out.DetectorAlert, Review: out.Review, Incomplete: out.Incomplete,
		Family: out.Family, Risk: float32(out.RiskScore), Source: out.Basis, ModelIsAttack: out.ModelAttack,
	}, fields, err
}
