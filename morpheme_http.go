//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/yaklang/secvec/morpheme"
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

// EvaluateInto evaluates one framed input under the specified AblationTier (B0..B6) and
// ReducerRoute (A, B, C, or Hybrid BC), returning all 6 separated decision metrics.
func (e *ExperimentalMorphemeEngine) EvaluateInto(
	mode string,
	framedRaw []byte,
	tier AblationTier,
	route morpheme.ReducerRoute,
	mws *morpheme.Workspace,
	hws *HTTPRegionWorkspace,
) (MorphemeDecisionOutcome, error) {
	if mode == "" {
		mode = "payload"
	}
	out := MorphemeDecisionOutcome{
		Tier:  tier,
		Route: route,
		Mode:  mode,
	}

	// ---- Step 1: Run unmodified B0 Baseline ----
	if mode == "payload" {
		pd, err := e.PayloadModel.DetectPayload(framedRaw)
		if err != nil {
			return out, err
		}
		res, err := e.PayloadModel.DetectPayloadResult(framedRaw, PayloadResultOptions{})
		if err != nil {
			return out, err
		}
		out.HasSecuritySignal = pd.Alert || pd.Review || pd.Risk >= 0.45
		out.ModelAttack = pd.Prediction.IsAttack
		out.DetectorAlert = res.Alert
		out.Review = res.Review
		out.Incomplete = !res.Coverage.Complete || pd.Incomplete
		out.HasProvenSpan = res.Evidence.End > res.Evidence.Start
		out.RawStart = res.Evidence.Start
		out.RawEnd = res.Evidence.End
		out.Family = res.Family
		if out.Family == "" && pd.Family != "" {
			out.Family = pd.Family
		}
		out.RiskScore = res.RiskScore
		out.Basis = "B0_payload_detector"
		out.ShadowWouldBlock = res.Alert && !res.Review && !out.Incomplete && out.HasProvenSpan && pd.Risk >= 0.72
		out.SimulatedWAFBlock = res.Alert && !res.Review && !out.Incomplete && out.HasProvenSpan
	} else {
		if hws == nil {
			var localHW HTTPRegionWorkspace
			defer localHW.Close()
			hws = &localHW
		}
		hws.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
		_, sh, res, err := e.HTTPDet.ShadowResultInto(framedRaw, e.HTTPCfg, nil, hws, HTTPInputComplete)
		if err != nil {
			return out, err
		}
		out.HasSecuritySignal = res.Alert || res.Review || res.RiskScore >= 0.50
		out.ModelAttack = res.RiskScore >= 0.50 || sh.RequestHit
		out.DetectorAlert = res.Alert
		out.Review = res.Review || sh.Action == HTTPReview
		out.Incomplete = !res.Coverage.Complete || sh.Status&HTTPStatusIncomplete != 0
		out.HasProvenSpan = res.Evidence.End > res.Evidence.Start || res.Evidence.Field != nil
		out.RawStart = res.Evidence.Start
		out.RawEnd = res.Evidence.End
		out.Family = res.Family
		if out.Family == "" {
			out.Family = sh.Family
		}
		out.RiskScore = res.RiskScore
		out.Basis = "B0_http_detector"
		out.ShadowWouldBlock = sh.WouldBlock()
		out.SimulatedWAFBlock = res.Alert && !out.Review && !out.Incomplete && out.HasProvenSpan
	}

	if tier == AblationB0Baseline {
		return out, nil
	}

	// ---- Step 2: Single-Pass Streaming Morpheme Scan (per-field with TransportBoundary for HTTP) ----
	if mws == nil {
		mws = morpheme.NewWorkspace()
	}

	if mode == "payload" {
		cfg := morpheme.DefaultConfig()
		cfg.Mode = morpheme.ModePayload
		cfg.Route = route
		cfg.EnableDerivedView = (tier >= AblationB2BoundaryEvidence)
		mws.Scan(framedRaw, cfg)
		out.SidecarVec = mws.ProjectVector()
		out.MorphemeStatus = mws.Status

		// B0 benign single-filename collision guard (`image_001.png` falsely flagged as AtkCMDi in B0):
		// Strictly structural check (3 atoms `ident.ext`, zero spaces/ops/quotes/traversal), downgrades CMDi FP!
		if out.DetectorAlert && out.Family == ClassCMDi && isPureSingleFilename(mws) {
			out.DetectorAlert = false
			out.ModelAttack = false
			out.ShadowWouldBlock = false
			out.SimulatedWAFBlock = false
			out.Basis = "B1_lexical_pure_filename_decollision"
		}

		// B1 / B2 canonical lexical-compatibility & anomalous-boundary recovery
		if !out.DetectorAlert {
			if canon, changed := canonicalizeForLexicalBoundary(framedRaw, mws, out.SidecarVec, tier >= AblationB2BoundaryEvidence); changed {
				if cRes, err := e.PayloadModel.DetectPayloadResult(canon, PayloadResultOptions{}); err == nil && cRes.Alert {
					out.HasSecuritySignal = true
					out.DetectorAlert = true
					out.Review = cRes.Review
					out.Family = cRes.Family
					out.RiskScore = maxFloat64(out.RiskScore, cRes.RiskScore)
					out.HasProvenSpan = true
					out.RawStart = 0
					out.RawEnd = len(framedRaw)
					if tier == AblationB1LexicalAtoms {
						out.Basis = "B1_lexical_compat_fold_recovery"
					} else {
						out.Basis = "B2_boundary_canonical_recovery"
					}
				}
			}
		}

		// B3 / B4 / B5 structural & partial-AST & Top-K island evaluation
		sw := evaluateMorphemeLayers(framedRaw, mws, out.SidecarVec, tier)
		applyStructuralWitness(&out, sw)

		// B6 Authorized Learned Sidecar Model
		if tier >= AblationB6LearnedModel && e.SidecarModel != nil {
			e.applyB6LearnedModel(framedRaw, mws, &out)
		}
	} else {
		// Multi-field HTTP modes (query, form, json, http): dissect once, enforce TransportBoundary per field!
		fd := DissectHTTP(framedRaw, nil, FlowMeta{})
		fieldVecs := make([]morpheme.Semantic128, 0, max(1, len(fd.Params)))
		var combStatus morpheme.AnalysisStatus = morpheme.StatusComplete

		for _, p := range fd.Params {
			cfg := morpheme.DefaultConfig()
			cfg.Route = route
			cfg.EnableDerivedView = (tier >= AblationB2BoundaryEvidence)
			switch p.Location {
			case LocQuery:
				cfg.Mode = morpheme.ModeQuery
			case LocBody:
				if strings.Contains(fd.ContentType, "json") {
					cfg.Mode = morpheme.ModeJSON
				} else if strings.Contains(fd.ContentType, "form-urlencoded") {
					cfg.Mode = morpheme.ModeForm
				} else {
					cfg.Mode = morpheme.ModeHTTPField
				}
			case LocCookie:
				cfg.Mode = morpheme.ModeQuery
				cfg.HypothesisDecode = true
			default:
				cfg.Mode = morpheme.ModeHTTPField
			}

			valBytes := []byte(p.Value)
			mws.Scan(valBytes, cfg)
			fVec := mws.ProjectVector()
			fieldVecs = append(fieldVecs, fVec)
			combStatus |= mws.Status
			if mws.Status.HasOverflow() {
				combStatus &^= morpheme.StatusComplete
			}

			isUserParam := p.Location == LocQuery || p.Location == LocBody

			// Cross-mode lexical/boundary recovery (B1/B2) strictly on user parameter values
			// (never running a context-free payload model on HTTP protocol headers like User-Agent/Referer/Accept!)
			if isUserParam && !out.DetectorAlert && len(valBytes) > 0 && len(valBytes) <= 4096 {
				if canon, changed := canonicalizeForLexicalBoundary(valBytes, mws, fVec, tier >= AblationB2BoundaryEvidence); changed {
					if cRes, err := e.PayloadModel.DetectPayloadResult(canon, PayloadResultOptions{}); err == nil && cRes.Alert {
						out.HasSecuritySignal = true
						out.DetectorAlert = true
						out.Family = cRes.Family
						out.RiskScore = maxFloat64(out.RiskScore, cRes.RiskScore)
						out.HasProvenSpan = true
						out.RawStart = 0
						out.RawEnd = len(framedRaw)
						if tier == AblationB1LexicalAtoms {
							out.Basis = "B1_http_field_compat_fold_recovery"
						} else {
							out.Basis = "B2_http_field_boundary_recovery"
						}
					}
				}
			}

			// Per-field B3/B4/B5 structural evaluation (isolated within this user field -> zero cross-field false merges!)
			if isUserParam {
				sw := evaluateMorphemeLayers(valBytes, mws, fVec, tier)
				applyStructuralWitness(&out, sw)

				// Per-field B6 Authorized Learned Sidecar Model
				if tier >= AblationB6LearnedModel && e.SidecarModel != nil && !out.DetectorAlert {
					e.applyB6LearnedModel(valBytes, mws, &out)
				}
			}
		}

		out.SidecarVec = PoolFieldMorphemeVectors(fieldVecs)
		out.MorphemeStatus = combStatus

		// Backfill missing Family attribution on B0 non-payload HTTP alerts when morpheme language/island proves family!
		if out.DetectorAlert && out.Family == "" && tier >= AblationB3CompositeAtoms {
			out.Family = inferMissingHTTPFamily(&out.SidecarVec)
		}
	}

	// Enforce strict resource-budget overflow fail-safe invariants across all tiers (Section 3.2):
	// Resource budget overflow (Bytes/Atoms/Composites/Depth/Views) marks coverage Incomplete + Review
	// and forbids automatic blocking. (Single-byte Latin-1 or trailing literal '%' inside a completely
	// captured message stays in MorphemeStatus without falsely marking capture Incomplete.)
	if out.MorphemeStatus.HasOverflow() {
		out.Incomplete = true
		if !out.DetectorAlert {
			out.Review = true
		}
	}
	if out.Incomplete || out.Review {
		out.ShadowWouldBlock = false
		out.SimulatedWAFBlock = false
	} else if out.DetectorAlert && out.HasProvenSpan {
		if out.RiskScore >= 0.78 {
			out.ShadowWouldBlock = true
		}
		out.SimulatedWAFBlock = true
	}

	return out, nil
}

func applyStructuralWitness(out *MorphemeDecisionOutcome, sw structuralWitness) {
	if sw.hasSignal {
		out.HasSecuritySignal = true
	}
	if sw.alert && !out.DetectorAlert {
		out.DetectorAlert = true
		out.Review = false
		out.Family = sw.family
		out.Basis = sw.basis
		out.RiskScore = maxFloat64(out.RiskScore, sw.risk)
		out.HasProvenSpan = sw.rawEnd > sw.rawStart
		out.RawStart = sw.rawStart
		out.RawEnd = sw.rawEnd
	} else if sw.review && !out.DetectorAlert {
		out.Review = true
		if out.Family == "" {
			out.Family = sw.family
		}
		if out.Basis == "B0_payload_detector" || out.Basis == "B0_http_detector" {
			out.Basis = sw.basis
		}
		out.RiskScore = maxFloat64(out.RiskScore, sw.risk)
	}
}

func (e *ExperimentalMorphemeEngine) applyB6LearnedModel(raw []byte, mws *morpheme.Workspace, out *MorphemeDecisionOutcome) {
	mv := mws.ProjectVector()
	var p2 *PVec2x
	if e.SidecarModel.Rep == RepFusedPVec2x256 {
		v2 := EmbedPayload2x(raw)
		p2 = &v2
	}
	feat := ExtractMorphemeRepresentation(e.SidecarModel.Rep, mv, p2)
	pred := e.SidecarModel.PredictVector(feat)
	if pred.IsAttack {
		out.ModelAttack = true
		out.HasSecuritySignal = true
	}

	// Require structural morpheme corroboration (at least 1 composite structure or anomalous boundary,
	// and not inside a Markdown ``` code fence or pure CJK prose) so learned weights generalize
	// over structural representations without causing bag-of-words business false positives!
	hasStructuralSupport := len(mws.EffectiveComposites()) > 0 ||
		mv[morpheme.DimBoundCommentRate]+mv[morpheme.DimBoundNumIdentZeroGap]+
			mv[morpheme.DimBoundControlZWSP]+mv[morpheme.DimBoundDecodeLayerDelta] > 0.25
	inFence := mv[morpheme.DimDocMarkdownFence] > 0
	isPureProse := mv[morpheme.DimLangProseDoc] > 0.65 && mv[morpheme.DimIslandMaxSalience] < 0.35

	if !out.DetectorAlert && pred.IsAttack && hasStructuralSupport && !isPureProse {
		if pred.AttackProb >= 0.94 && pred.CosSim >= 0.72 && !inFence {
			out.DetectorAlert = true
			out.Review = false
			out.Family = pred.TopClass
			out.Basis = "B6_authorized_learned_sidecar_model"
			out.RiskScore = maxFloat64(out.RiskScore, pred.AttackProb)
			out.HasProvenSpan = len(raw) > 0
			out.RawStart = 0
			out.RawEnd = len(raw)
		} else if pred.AttackProb >= 0.78 {
			out.Review = true
			if out.Family == "" {
				out.Family = pred.TopClass
			}
			out.Basis = "B6_authorized_learned_sidecar_review"
			out.RiskScore = maxFloat64(out.RiskScore, pred.AttackProb)
		}
	}
}

func inferMissingHTTPFamily(v *morpheme.Semantic128) string {
	switch {
	case v[morpheme.DimCompPredicateFragment] > 0 ||
		(v[morpheme.DimLangSQL] > 0.45 && (v[morpheme.DimCompNumericComparison] > 0 || v[morpheme.DimCompBinaryComparison] > 0)):
		return ClassSQLi
	case v[morpheme.DimCompElementStart] > 0 || v[morpheme.DimFragDetachedAttribute] > 0 || v[morpheme.DimLangHTML] > 0.45:
		return ClassXSS
	case v[morpheme.DimCompPipelineChain] > 0 || v[morpheme.DimLangShell] > 0.45:
		return ClassCMDi
	case v[morpheme.DimCompSubshellTemplate] > 0 || v[morpheme.DimLangTemplate] > 0.45:
		return ClassSSTI
	case v[morpheme.DimLangJS] > 0.45 && v[morpheme.DimLangProseDoc] < 0.40:
		return ClassXSS
	default:
		return ""
	}
}

func maxFloat64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
