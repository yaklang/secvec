package secvec

// FieldPrediction pairs one detached field with its score. The score
// alone does not decide the outcome of a request.
type FieldPrediction struct {
	Field      ProjectedField
	Prediction Prediction
}

// PredictionSink receives one result per fully projected field.
type PredictionSink interface{ AcceptPrediction(FieldPrediction) }

// FieldScorer connects a FieldSession projection to a model. Set Model
// and Dst before registering the scorer as a ProjectionSink.
type FieldScorer struct {
	Model *Model
	Dst   PredictionSink
}

// AcceptProjection never scores an incomplete vector as if missing
// coordinates had been measured as zero.
func (s *FieldScorer) AcceptProjection(v ProjectedField) {
	if v.Partial || s == nil || s.Model == nil || s.Dst == nil {
		return
	}
	s.Dst.AcceptPrediction(FieldPrediction{Field: v, Prediction: s.Model.PredictFast2x(v.Vector)})
}
