//go:build minirehs_regions

package secvec

// HTTPSelectedField retains the model input and its rank without retaining
// a borrowed field name, a byte window or an executor. Position is one-based
// in final selection order. Index identifies the occurrence before ranking.
type HTTPSelectedField struct {
	Index, Position int
	Identifier      bool
	Location        ParamLocation
	Score           float32
	Vector          HTTPParamVector
	Prediction      HTTPParamPrediction
	Source          HTTPFieldOffsets
}

// HTTPDecision is the decision from the same pass as the selected fields.
// An alert can have coverage issues without a pending review.
type HTTPDecision struct {
	Alert, Review, Incomplete bool
	Reasons                   HTTPReviewReason
	Issues                    HTTPScanIssue
	Outcome                   HTTPReviewOutcome
	Evidence                  HTTPBehaviorEvidence
	Attribution               HTTPAttribution
	Resolution                HTTPResolution
	Deselected                int
	SelectionCapped           bool
}

// SelectionInto snapshots a result before workspace reuse. Supply the
// source map from the same DetectSourceTraceInto call or nil. A zero span
// means unavailable. SelectionInto never reopens a field to locate it.
// The returned slice belongs to the caller and reuses dst when it fits.
func (r *HTTPDetection) SelectionInto(dst []HTTPSelectedField, sources *HTTPSourceMap) (HTTPDecision, []HTTPSelectedField) {
	d := HTTPDecision{Alert: r.Alert, Review: r.Review, Incomplete: r.Incomplete, Reasons: r.ReviewReasons(),
		Issues: r.Regions.CoverageIssues(), Outcome: r.Outcome, Evidence: r.Evidence, Attribution: r.Attribution,
		Resolution: r.Resolution, Deselected: r.Regions.Deselected, SelectionCapped: r.Regions.SelectionCapped}
	dst = dst[:0]
	for i := range r.Regions.Fields {
		f := &r.Regions.Fields[i]
		v := HTTPSelectedField{Index: f.Index, Position: i + 1, Identifier: f.Identifier, Location: f.Location,
			Score: f.Rank, Vector: f.Vector, Prediction: f.Prediction}
		if sources != nil && uint(f.Index) < uint(len(sources.Fields)) {
			v.Source = sources.Fields[f.Index]
		}
		dst = append(dst, v)
	}
	return d, dst
}
