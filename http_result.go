//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// Compute the full first-stage margin from the same retained vectors,
// even if the native detector short-circuited the forest.
func (d *HTTPDetector) requestScore(r *HTTPDetection, w *HTTPRegionWorkspace) float64 {
	v := HTTPMultiReport{Regions: r.Regions}
	copy(v.Vector[:128], w.global[:])
	v.pool()
	return sigmoid64(d.filter.request.forest.margin(v.Vector[:]))
}

func (r *HTTPDetection) wireAnomaly(issues HTTPScanIssue) bool {
	const wire = HTTPAmbiguousTarget | HTTPMalformedHeader | HTTPBodyLengthMismatch |
		HTTPFramingConflict | HTTPTransferCoding | HTTPChunkFraming
	return issues&wire != 0 || r.Regions.Stats.ProtocolAnomaly()
}

func (b HTTPBehavior) family() string {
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
	default:
		// Callback addresses alone cannot establish an attack family.
		return ""
	}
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
// calls DetectInto once, independently of the optional shadow policy.
func (d *HTTPDetector) DetectResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState) (DetectionResult, error) {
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
	t := httpWireTrace{raw: raw, spans: w.resultSpans[:0], checkEnvelope: true}
	w.wireTrace = &t
	r, err := d.DetectInto(raw, cfg, profile, w)
	w.wireTrace = nil
	w.resultSpans = t.spans
	if err != nil {
		if len(raw) == 0 {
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
		InputBytes: len(raw), PayloadBytes: stats.PayloadBytes, Fields: stats.InputFields,
		Selected: len(r.Regions.Fields), Deselected: r.Regions.Deselected, Omitted: stats.OmittedFields, Issues: issues,
		UnsupportedRequestLine: w.budget.unsupportedLine,
	}
	out.Alert, out.Review = r.Alert, r.Review
	out.ProtocolAnomaly = w.budget.unsupportedLine || r.wireAnomaly(issues)
	out.PolicyViolation = uint16(r.PolicyViolation)
	out.RiskSource, out.RiskScore = HTTPRequestRisk, d.requestScore(&r, w)
	attr := r.Attribution
	out.Attribution = string(attr.Source)
	bound := attr.Source == HTTPAlertBehavior && attr.Index == r.Evidence.Index && attr.Location == r.Evidence.Location
	if bound {
		out.Family = r.Evidence.Kind.family()
		out.Evidence.Decoded = r.Evidence.Track == ragel.TrackDecoded
	}
	if attr.Location != "" && uint(attr.Index) < uint(len(t.spans)) && attr.Index < len(w.views.fields) {
		a := &w.views.fields[attr.Index]
		span := t.spans[attr.Index]
		out.Evidence.Start, out.Evidence.End = span.Start, span.End
		// Refine only the detached evidence. Source maps and field
		// traces continue to describe the complete input value.
		if p := t.directive; bound && r.Evidence.Kind == HTTPBehaviorPromptDirective &&
			span.Start >= 0 && p.start >= 0 && p.start < p.end && p.end <= span.End-span.Start {
			out.Evidence.Start, out.Evidence.End = span.Start+p.start, span.Start+p.end
		}
		field := &DetectionField{Index: attr.Index, Location: attr.Location, Layers: a.layers,
			Component: [...]string{"value", "name", "pair"}[a.component],
			Position:  w.positionRole(attr.Location, a), Container: traceContainer(attr.Location, a.container)}
		out.Evidence.Field = field
		for j := range r.Regions.Fields {
			v := &r.Regions.Fields[j]
			if v.Index != attr.Index || v.Location != attr.Location {
				continue
			}
			field.Rank, field.Role = j+1, v.Vector.Role()
			if bound && !v.Identifier && r.Evidence.Kind == HTTPBehaviorSystemPath && v.Vector[DimPrimPathTraversal] >= minHTTPValueRisk {
				out.Family = ClassPathTraversal
			}
			if w.semantic != nil {
				out.Syntax = w.semantic.syntax(w, j)
			} else if p, ok := w.RegionStructure(j); ok {
				ctx := detectionSyntax(&p)
				out.Syntax = &ctx
			}
			break
		}
		if field.Rank == 0 || a.unstable || a.conflict || a.residual || a.invalidEscapes != 0 ||
			attr.Location == LocCookie && (a.layers != 0 || out.Evidence.Decoded) {
			out.Uncertainty |= AmbiguousContext
		}
	} else if r.Alert {
		out.Uncertainty |= AmbiguousContext
	}
	out.summarize()
	return out, nil
}
