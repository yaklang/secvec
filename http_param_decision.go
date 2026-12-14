package secvec

import "sync"

// HTTPParamReport retains the complete legacy report. Fields are in the same
// order as Legacy.Dissection.Params. Alert and Review are mutually exclusive.
// Review preserves lower-tier hits lacking field support. A new field-only
// alert carries no inferred attack family or tier.
type HTTPParamReport struct {
	Legacy FlowAnalysisReport    `json:"legacy"`
	Fields []HTTPParamPrediction `json:"fields"`
	Alert  bool                  `json:"alert"`
	Review bool                  `json:"review"`
}

var paramViewsPool = sync.Pool{New: func() any { return new(httpParamViews) }}

// AnalyzeHTTPWithParamModel opts in to request-level fusion without modifying
// the engine or its models. A nil or zero model keeps the original alert decision.
// Both classifiers share a single dissection. Results are owned by the caller.
func (e *Engine) AnalyzeHTTPWithParamModel(rawReq, rawResp []byte, meta FlowMeta, m *HTTPParamModel) HTTPParamReport {
	if m == nil || len(m.trees) == 0 {
		legacy := e.AnalyzeHTTP(rawReq, rawResp, meta)
		return HTTPParamReport{Legacy: legacy, Alert: legacy.RequestVerdict.IsAttack || legacy.TopPayload.IsAttack || len(legacy.ParamHits) > 0}
	}
	w := paramViewsPool.Get().(*httpParamViews)
	w.fields = w.fields[:0]
	w.out = w.out[:0]
	fd := dissectHTTPOwned(rawReq, rawResp, meta, w)
	legacy := e.analyzeDissection(rawReq, rawResp, meta, nil, fd, w.fields)
	result := m.assess(legacy, w)
	paramViewsPool.Put(w)
	return result
}

// Record the original field index before ParamHits is sorted by confidence.
// Identical keys and values can occur in different JSON objects.
type httpFieldDecision uint8

const (
	fieldUnmarked httpFieldDecision = iota
	fieldExcluded
	fieldHit
)

func protectedHTTPHit(p Prediction) bool {
	tier := p.TriageTier()
	return tier == TierHigh || tier == TierCritical
}

func (m *HTTPParamModel) assess(legacy FlowAnalysisReport, w *httpParamViews) HTTPParamReport {
	out := HTTPParamReport{Legacy: legacy, Fields: make([]HTTPParamPrediction, len(w.out))}
	// Retain request verdicts, high-priority hits (even if not top ranked),
	// and any positive fallback without an attributable field.
	out.Alert = legacy.RequestVerdict.IsAttack || protectedHTTPHit(legacy.TopPayload) ||
		(legacy.TopPayload.IsAttack && len(legacy.ParamHits) == 0)
	for i := range legacy.ParamHits {
		if protectedHTTPHit(legacy.ParamHits[i].Verdict) {
			out.Alert = true
			break
		}
	}
	hits := 0
	for i := range w.out {
		v, field := &w.out[i], &w.fields[i]
		pred := m.Predict(v)
		out.Fields[i] = pred
		switch field.decision {
		case fieldExcluded:
			// Keep the field score visible without reviving excluded metadata.
			continue
		case fieldHit:
			hits++
			if pred.SupportsHit || field.truncated || field.broken || field.noTrack {
				out.Alert = true
			}
		}
		// A high score alone on a new field is insufficient for promotion.
		if pred.HighConfidence && (v[DimHTTPParamRisk] > 0 || v[Dim2xMultiPrimConfirm] > 0 || v[Dim2xShortProbeRisk] > 0) {
			out.Alert = true
		}
	}
	if hits != len(legacy.ParamHits) {
		out.Alert = true
	}
	out.Review = !out.Alert && hits > 0
	return out
}
