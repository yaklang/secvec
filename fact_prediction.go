package secvec

// fieldPrediction retains one vector and model result. A field score alone
// cannot issue an HTTP decision. Policy is a distinct aggregation step.
type fieldPrediction struct {
	field      projectedField
	prediction Prediction
}

type predictionOutput interface{ acceptPrediction(fieldPrediction) }

type fieldScorer struct {
	model *Model
	dst   predictionOutput
}

func (s *fieldScorer) acceptField(v projectedField) {
	s.dst.acceptPrediction(fieldPrediction{field: v, prediction: s.model.PredictFast2x(v.vector)})
}
