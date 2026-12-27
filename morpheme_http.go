//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/yaklang/minirehs/morpheme"
)

// ExperimentalMorphemeEngine runs controlled B0..B6 progressive evaluations across all 5
// input modes ("payload", "query", "form", "json", "http") while keeping every baseline B0
// detector/model immutable and thread-safe per worker workspace.
type ExperimentalMorphemeEngine struct {
	PayloadModel *Model
	HTTPDet      *HTTPDetector
	HTTPCfg      HTTPMultiConfig
	SidecarModel *MorphemeSidecarModel
}

// NewExperimentalMorphemeEngine initializes B0..B6 using SecVec's production default models
// plus an optional B6 MorphemeSidecarModel trained strictly on authorized training data.
func NewExperimentalMorphemeEngine(sidecar *MorphemeSidecarModel) (*ExperimentalMorphemeEngine, error) {
	pm, err := DefaultPayloadModel()
	if err != nil {
		return nil, err
	}
	hd, err := DefaultHTTPDetector()
	if err != nil {
		return nil, err
	}
	hcfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		return nil, err
	}
	return &ExperimentalMorphemeEngine{
		PayloadModel: pm,
		HTTPDet:      hd,
		HTTPCfg:      hcfg,
		SidecarModel: sidecar,
	}, nil
}

// FrameModeBytes frames an input string into the exact wire representation expected by
// "payload", "query", "form", "json", or "http" mode.
func FrameModeBytes(mode, input string) ([]byte, error) {
	const host = "Host: example.test\r\n"
	switch mode {
	case "payload", "":
		return []byte(input), nil
	case "query":
		q := strings.TrimPrefix(input, "?")
		if q == "" {
			return nil, errors.New("empty query")
		}
		// URL-encode bare spaces/newlines if caller passed unencoded value for cross-mode test
		if strings.ContainsAny(q, " \t\r\n#") {
			r := strings.NewReplacer(" ", "%20", "\t", "%09", "\r", "%0D", "\n", "%0A", "#", "%23")
			q = r.Replace(q)
		}
		return []byte("GET /?" + q + " HTTP/1.1\r\n" + host + "\r\n"), nil
	case "form":
		return []byte(fmt.Sprintf(
			"POST / HTTP/1.1\r\n%sContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
			host, len(input), input,
		)), nil
	case "json":
		body := input
		if !json.Valid([]byte(body)) {
			encoded, _ := json.Marshal(map[string]string{"input": input})
			body = string(encoded)
		}
		return []byte(fmt.Sprintf(
			"POST / HTTP/1.1\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			host, len(body), body,
		)), nil
	case "http":
		head, body, found := strings.Cut(input, "\r\n\r\n")
		if !found {
			head, body, _ = strings.Cut(input, "\n\n")
		}
		head = strings.TrimRight(head, "\r\n")
		head = strings.ReplaceAll(strings.ReplaceAll(head, "\r\n", "\n"), "\n", "\r\n")
		return []byte(head + "\r\n\r\n" + body), nil
	default:
		return nil, fmt.Errorf("unsupported mode %q", mode)
	}
}

// TraceHTTPInto returns the native shadow decision and the complete
// parameter windows from the very same scan. The wire windows borrow raw.
// No search by field value is used: identical values keep distinct indices.
func (e *ExperimentalMorphemeEngine) TraceHTTPInto(raw []byte, w *HTTPRegionWorkspace) (DetectionResult, HTTPShadowDecision, []MorphemeHTTPField, error) {
	if w == nil {
		w = new(HTTPRegionWorkspace)
		defer w.Close()
	}
	previous := w.framing
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	// A math fold changes the number of bytes. Preserve the source
	// interval separately from any localized subexpression. Never
	// add offsets in the folded text to the original interval.
	defer func() { w.foldedTrace = nil; w.SetFramingOptions(previous) }()
	previousExecution := w.execution
	w.execution = []FieldExecution{}
	defer func() { w.execution = previousExecution }()
	w.beginTrace(nil)
	r, sh, out, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
	trace := w.endTrace(&r, err)
	var fields []MorphemeHTTPField
	for i, t := range trace {
		if i >= len(w.resultSpans) || i >= len(w.views.fields) {
			continue
		}
		// An attachment or inferred pair can appear here only as
		// the owner of a complete structural observation.
		m := &w.views.fields[i]
		special := (m.fileContent && out.Family == ClassFileUpload || m.textPair && out.Family == ClassOpenRedirect) && t.Location == LocBody &&
			out.Alert && out.Coverage.Complete && out.Evidence.Localized && out.Evidence.Field != nil && out.Evidence.Field.Index == i
		if !special && !morphemeParameter(t.Location, &w.views.fields[i]) {
			continue
		}
		// A parsed suffix with conflicting framing is not a complete
		// application parameter. Keep independent query diagnostics.
		const unframed = HTTPBodyLengthMismatch | HTTPFramingConflict | HTTPChunkFraming | HTTPTransferCoding
		if t.Location == LocBody && out.Coverage.Issues&unframed != 0 {
			continue
		}
		span := w.resultSpans[i]
		if span.End <= span.Start {
			span = w.foldedTrace[i]
		}
		if span.Start < 0 || span.End <= span.Start || span.End > len(raw) {
			continue
		}
		mode := fieldMode(t.Location, m.container)
		if m.textPair {
			mode = morpheme.ModeHTTPField
		}
		var exec *FieldExecution
		if i < len(w.execution) {
			exec = &w.execution[i]
		}
		fields = append(fields, MorphemeHTTPField{Execution: exec, Index: i, Location: t.Location, Mode: mode,
			Raw: raw[span.Start:span.End], Wire: span, Attributed: out.Evidence.Field != nil && out.Evidence.Field.Index == i && out.Evidence.Field.Location == t.Location})
	}
	return out, sh, fields, err
}

// EvaluateInto separates native decisions from offline ablation signals.
// A lexical transform, composite, pooled vector or B6 class prediction
// cannot independently create an alert, proof, family or block.
func (e *ExperimentalMorphemeEngine) EvaluateInto(mode string, raw []byte, tier AblationTier, route morpheme.ReducerRoute, mws *morpheme.Workspace, hws *HTTPRegionWorkspace) (MorphemeDecisionOutcome, error) {
	if mode == "" {
		mode = "payload"
	}
	out := MorphemeDecisionOutcome{Tier: tier, Route: route, Mode: mode}
	var fields []MorphemeHTTPField
	if mode == "payload" {
		pd, err := e.PayloadModel.DetectPayload(raw)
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
		res, sh, params, err := e.TraceHTTPInto(raw, hws)
		if err != nil {
			return out, err
		}
		fields = params
		out.HasSecuritySignal = res.Alert || res.Review || sh.RequestHit
		out.ModelAttack = sh.RequestHit
		out.DetectorAlert, out.Review = res.Alert, res.Review || sh.Action == HTTPReview
		out.Incomplete = !res.Coverage.Complete || sh.Status&HTTPStatusIncomplete != 0
		out.RawStart, out.RawEnd = res.Evidence.Start, res.Evidence.End
		out.HasProvenSpan = res.Alert && res.Evidence.Localized && out.RawStart >= 0 && out.RawEnd > out.RawStart && out.RawEnd <= len(raw)
		out.Family, out.RiskScore, out.Basis = res.Family, res.RiskScore, "native_http_"+res.Attribution
		out.ShadowWouldBlock = sh.WouldBlock()
		out.SimulatedWAFBlock = out.ShadowWouldBlock && out.HasProvenSpan
	}
	if !out.HasProvenSpan {
		out.RawStart, out.RawEnd = 0, 0
	}
	if tier == AblationB0Baseline {
		return out, nil
	}
	if mws == nil {
		mws = morpheme.NewWorkspace()
	}
	cfg := morpheme.DefaultConfig()
	cfg.Route, cfg.EnableDerivedView = route, tier >= AblationB2BoundaryEvidence
	observe := func(value []byte, v morpheme.Semantic128) {
		out.HasSecuritySignal = out.HasSecuritySignal || ablationSignal(mws, &v, tier)
		if tier >= AblationB6LearnedModel && e.SidecarModel != nil && !mws.Status.IsIncomplete() {
			var p2 *PVec2x
			if e.SidecarModel.Rep == RepFusedPVec2x256 || e.SidecarModel.Rep == RepFusedCore {
				legacy := EmbedPayload2x(value)
				p2 = &legacy
			}
			p := e.SidecarModel.PredictVector(ExtractMorphemeRepresentation(e.SidecarModel.Rep, v, p2))
			out.ModelAttack = out.ModelAttack || p.IsAttack
			out.HasSecuritySignal = out.HasSecuritySignal || p.IsAttack
		}
	}
	if mode == "payload" {
		mws.Scan(raw, cfg)
		out.SidecarVec, out.MorphemeStatus = mws.ProjectVector(), mws.Status
		observe(raw, out.SidecarVec)
	} else {
		out.SidecarVec, out.MorphemeStatus = projectMorphemeFields(fields, mws, cfg, observe)
	}
	if out.MorphemeStatus.HasOverflow() {
		out.Incomplete, out.Review = true, true
		out.DetectorAlert, out.ShadowWouldBlock, out.SimulatedWAFBlock = false, false, false
		out.HasProvenSpan, out.RawStart, out.RawEnd = false, 0, 0
		out.Basis = "morpheme_budget"
	}
	return out, nil
}

// Ablations describe evidence available by a layer. They cannot feed
// synthetic classifications back into the native shadow policy.
func ablationSignal(w *morpheme.Workspace, v *morpheme.Semantic128, tier AblationTier) bool {
	if v[morpheme.DimMixedScriptToken] > 0 || v[morpheme.DimControlInvalidFrac] > 0 {
		return true
	}
	if tier >= AblationB2BoundaryEvidence && (v[morpheme.DimBoundNumIdentZeroGap] > 0 || v[morpheme.DimBoundControlZWSP] > 0 || v[morpheme.DimBoundCommentRate] > 0 || v[morpheme.DimBoundDecodeLayerDelta] > 0) {
		return true
	}
	if tier >= AblationB3CompositeAtoms && (v[morpheme.DimCompPipelineChain] > 0 || v[morpheme.DimCompPredicateFragment] > 0 || v[morpheme.DimCompSubshellTemplate] > 0) {
		return true
	}
	if tier >= AblationB4PartialASTRelation && (w.EffectiveFragments().Has(morpheme.FragLeftOpenFragment) || w.EffectiveFragments().Has(morpheme.FragDetachedAttribute)) {
		return true
	}
	return tier >= AblationB5SemanticVector && v[morpheme.DimIslandMaxSalience] > 0 && v[morpheme.DimTruthConstantTrue] > 0
}
