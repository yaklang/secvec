//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

func (r *HTTPDetection) wireAnomaly(issues HTTPScanIssue) bool {
	const wire = HTTPAmbiguousTarget | HTTPMalformedHeader | HTTPBodyLengthMismatch |
		HTTPFramingConflict | HTTPTransferCoding | HTTPChunkFraming
	return issues&wire != 0 || r.Regions.Stats.ProtocolAnomaly()
}

// Family maps the observed behavior to its evidence family. The final
// detector decision may also include independent field or model evidence.
func (b HTTPBehavior) Family() string {
	switch b {
	case HTTPBehaviorCommand:
		return ClassCMDi
	case HTTPBehaviorSQL:
		return ClassSQLi
	case HTTPBehaviorExternalEntity:
		return ClassXXE
	case HTTPBehaviorSystemPath:
		return ClassReconScanner
	case HTTPBehaviorActiveMarkup:
		return ClassXSS
	case HTTPBehaviorServerScript:
		return ClassCodeWebShell
	case HTTPBehaviorPromptDirective:
		return ClassPromptInjection
	case HTTPBehaviorTemplateProbe:
		return ClassSSTI
	case HTTPBehaviorDeserialization:
		return ClassDeserialization
	case HTTPBehaviorSSRF:
		return ClassSSRF
	case HTTPBehaviorOpenRedirect:
		return ClassOpenRedirect
	case HTTPBehaviorQueryOperator:
		return ClassNoSQLiLDAPi
	case HTTPBehaviorTrustHeaderPoison, HTTPBehaviorAuthTamper:
		return ClassAuthTamper
	case HTTPBehaviorSmuggling, HTTPBehaviorHeaderBoundary:
		return ClassCRLF
	case HTTPBehaviorJSONParser:
		return ClassJSONParser
	case HTTPBehaviorFileUpload:
		return ClassFileUpload
	case HTTPBehaviorHPP:
		return ClassHPP
	case HTTPBehaviorEmbeddedSmuggling:
		return ClassHTTPSmuggling
	case HTTPBehaviorPromptInjection:
		return ClassPromptInjection
	case HTTPBehaviorDLPSecretPII:
		return ClassDLPSecretPII
	default:
		// Callback addresses and domain-only anomalies do not establish an attack family alone.
		return ""
	}
}

func refineBehaviorFamily(beh HTTPBehavior, v *HTTPParamVector, cur string) string {
	switch beh {
	case HTTPBehaviorSystemPath:
		if v[DimPrimPathTraversal] >= minHTTPValueRisk {
			return ClassPathTraversal
		}
	case HTTPBehaviorTemplateProbe:
		if v[Dim2xSubJNDILookup] >= minHTTPValueRisk && v[Dim2xSubSSTIEngine] < minHTTPValueRisk {
			return ClassJNDI
		}
	case HTTPBehaviorSQL:
		if v[DimPrimNoSQLLDAP] >= minHTTPValueRisk &&
			v[DimPrimSQLDML] < minHTTPValueRisk && v[DimPrimSQLFunc] < minHTTPValueRisk &&
			v[DimPrimTautology] < minHTTPValueRisk && v[Dim2xSubSQLiUnionStack] < minHTTPValueRisk &&
			v[Dim2xSubSQLiTimeError] < minHTTPValueRisk {
			return ClassNoSQLiLDAPi
		}
	}
	return cur
}

// DetectResultInto returns one detached observation of an HTTP request.
// The risk score is the original request forest's sigmoid margin, before
// value confirmation, contextual resolution, behavior and review. It is
// not a probability of attack or an encoding of the final Alert. Use
// the zero policy for the original operating point on complete inputs.
//
// Input completeness must be supplied by a trusted adapter. Optional
// syntax is taken only from the actual attributed field when available.
// Field byte offsets require a contiguous mapping into raw. The method
// runs a single detection, independently of the optional shadow policy.
func (d *HTTPDetector) DetectResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState) (DetectionResult, error) {
	out, err := w.beginResult(raw, input)
	if err != nil {
		return out, err
	}
	w.omitKeySketch = true
	var score float64
	r, err := d.detectInto(raw, cfg, profile, w, &score)
	w.omitKeySketch = false
	return w.finishResult(out, input, &r, score, err)
}

// ShadowResultInto evaluates the scored shadow policy and constructs a
// detached DetectionResult from the same request scan. Use it when both
// views are needed. Only the first return value borrows raw and workspace
// storage, with the same lifetime as ShadowInto. The shadow policy does
// not set the detector's alert, review or risk score.
func (d *HTTPDetector) ShadowResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState) (HTTPDetection, HTTPShadowDecision, DetectionResult, error) {
	out, err := w.beginResult(raw, input)
	if err != nil {
		s := HTTPShadowDecision{
			Action: HTTPReview, Status: HTTPStatusIncomplete | HTTPStatusConfigurationError,
			Reasons: HTTPInvalidConfiguration | HTTPUnclearCoverage,
		}
		if input != HTTPInputComplete {
			s.Status |= HTTPStatusUnknownContext
			s.Reasons |= HTTPUnverifiedInput
		}
		return HTTPDetection{}, s, out, err
	}
	r, s, err := d.ShadowInto(raw, cfg, profile, w, HTTPShadowOptions{Input: input, Scores: true})
	out, err = w.finishResult(out, input, &r, s.RequestScore, err)
	return r, s, out, err
}

func (w *HTTPRegionWorkspace) beginResult(raw []byte, input HTTPInputState) (DetectionResult, error) {
	var out DetectionResult
	out.Coverage.InputBytes = len(raw)
	if input != HTTPInputComplete {
		out.Uncertainty |= UnverifiedCapture
	}
	if w == nil || input > HTTPInputPartial {
		out.Review = true
		out.summarize()
		return out, errors.New("secvec: HTTP result requires a workspace and valid input state")
	}
	// Keep the trace header in the workspace. Only span storage survives
	// the call, never the borrowed request or its body mapping.
	w.resultTrace = httpWireTrace{raw: raw, spans: w.resultSpans[:0], checkEnvelope: true}
	w.wireTrace = &w.resultTrace
	return out, nil
}

func (w *HTTPRegionWorkspace) finishResult(out DetectionResult, input HTTPInputState, r *HTTPDetection, score float64, err error) (DetectionResult, error) {
	n := out.Coverage.InputBytes
	w.wireTrace = nil
	w.resultSpans = w.resultTrace.spans
	directive := w.resultTrace.directive
	w.resultTrace = httpWireTrace{}
	if err != nil {
		if n == 0 {
			out.Coverage.Issues = HTTPInputMissing
		}
		out.Review = true
		out.summarize()
		return out, err
	}
	stats := r.Regions.Stats
	issues := r.Regions.CoverageIssues()
	out.Coverage = DetectionCoverage{
		Complete:   input == HTTPInputComplete && !r.Incomplete && issues == 0 && !w.budget.unsupportedLine,
		InputBytes: n, PayloadBytes: stats.PayloadBytes, Fields: stats.InputFields,
		Selected: len(r.Regions.Fields), Deselected: r.Regions.Deselected, Omitted: stats.OmittedFields, Issues: issues,
		UnsupportedRequestLine: w.budget.unsupportedLine,
	}
	out.Alert, out.Review = r.Alert, r.Review
	if w.families != nil && out.Alert && out.Coverage.Complete {
		w.observeFamilySignals(r.Regions.Fields)
	}
	out.ProtocolAnomaly = w.budget.unsupportedLine || r.wireAnomaly(issues)
	out.PolicyViolation = uint16(r.PolicyViolation)
	out.SerializedContent = stats.SerializedContent
	if r.Business.Known() || r.Business.AppEncrypted || r.Business.Modalities != 0 {
		biz := r.Business
		out.Business = &biz
	}
	out.RiskSource, out.RiskScore = HTTPRequestRisk, score
	attr := r.Attribution
	out.Attribution = string(attr.Source)
	bound := attr.Source == HTTPAlertBehavior && attr.Index == r.Evidence.Index && attr.Location == r.Evidence.Location
	if bound {
		out.Family = r.Evidence.Kind.Family()
		out.Evidence.Decoded = r.Evidence.Track == ragel.TrackDecoded
	}
	if attr.Location != "" && uint(attr.Index) < uint(len(w.resultSpans)) && attr.Index < len(w.views.fields) {
		a := &w.views.fields[attr.Index]
		span := w.resultSpans[attr.Index]
		out.Evidence.Start, out.Evidence.End = span.Start, span.End
		// Refine only the detached evidence. Source maps and field
		// traces continue to describe the complete input value.
		if p := directive; bound && r.Evidence.Kind == HTTPBehaviorPromptDirective &&
			span.Start >= 0 && p.start >= 0 && p.start < p.end && p.end <= span.End-span.Start {
			out.Evidence.Start, out.Evidence.End = span.Start+p.start, span.Start+p.end
		}
		field := DetectionField{Index: attr.Index, Location: attr.Location, Layers: a.layers,
			Component: [...]string{"value", "name", "pair"}[a.component],
			Position:  w.positionRole(attr.Location, a), Container: traceContainer(attr.Location, a.container)}
		var syntax semanticSyntax
		for j := range r.Regions.Fields {
			v := &r.Regions.Fields[j]
			if v.Index != attr.Index || v.Location != attr.Location {
				continue
			}
			field.Rank, field.Role = j+1, v.Vector.Role()
			if bound && !v.Identifier {
				out.Family = refineBehaviorFamily(r.Evidence.Kind, &v.Vector, out.Family)
			}
			if w.semantic != nil {
				syntax = w.semantic.syntax(w, j)
			} else if p, ok := w.borrowRegionStructure(j); ok {
				syntax = semanticSyntax{value: detectionSyntax(p), present: true}
			}
			break
		}
		w.refineIsland(&out, r, span)
		// Both optional records belong to the result. Neither points
		// into a scanner slot or another caller's writable observation.
		if syntax.present {
			detail := &struct {
				field  DetectionField
				syntax DetectionSyntax
			}{field, syntax.value}
			out.Evidence.Field, out.Syntax = &detail.field, &detail.syntax
		} else {
			out.Evidence.Field = new(DetectionField)
			*out.Evidence.Field = field
		}
		if field.Rank == 0 || a.unstable || a.conflict || a.residual || a.invalidEscapes != 0 ||
			attr.Location == LocCookie && (a.layers != 0 || out.Evidence.Decoded) {
			out.Uncertainty |= AmbiguousContext
		}
	} else if r.Alert {
		out.Uncertainty |= AmbiguousContext
	}
	if out.Alert && !out.Review && out.Family == "" {
		if h := w.lastFieldHint; (h.Kind == HTTPBehaviorPromptInjection || h.Kind == HTTPBehaviorDLPSecretPII) &&
			(attr.Location == "" || (h.Index == attr.Index && h.Location == attr.Location)) {
			out.Family = h.Kind.Family()
		} else {
			for j := range r.Regions.Fields {
				fv := &r.Regions.Fields[j]
				if attr.Location != "" && (fv.Index != attr.Index || fv.Location != attr.Location) {
					continue
				}
				if !fv.Identifier && fv.Vector[DimPrimPromptInj] >= 0.75 && singleFamily(fv.Vector[:], promptOnlyMask) {
					out.Family = ClassPromptInjection
					break
				}
			}
		}
	}
	out.summarize()
	return out, nil
}
