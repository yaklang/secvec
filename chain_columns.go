package secvec

// All built-in heads use the same signed vocabulary, independently of
// width, calibration and weights. A byte extension is only made available
// when a caller explicitly installed a custom residual projector.
func (c *Chain) headDemand() (ordered, custom bool) {
	for _, st := range c.Stages {
		s, ok := st.(*ModelStage)
		if !ok || s.Model == nil || s.Model.lexical == nil {
			continue
		}
		if s.Model.usesOrderedKeys() {
			ordered = true
		} else {
			custom = true
		}
	}
	return
}

// This is the source acquisition for RunPayload, RunPayloadFast and
// RunPayload2x. All stages share the same embedding and key sequence.
func (c *Chain) payloadColumns(src []byte, signal *lexicalSignal) (PVec2x, *lexicalSignal, []byte) {
	if len(src) == 0 {
		return PVec2x{}, nil, nil
	}
	ordered, custom := c.headDemand()
	r := payloadColumns.Get().(*payloadColumn)
	r.ordered = ordered
	row, err := r.project(src, SensitivityBalanced, false)
	r.ordered = false
	if err != nil {
		markUnavailable(row[:])
	} else if ordered {
		signal.keys = r.signal.keys
	}
	payloadColumns.Put(r)
	if custom {
		return row, signal, src
	}
	return row, signal, nil
}

// Already-built vectors supplied together with an independent spelling
// have no column cursor. Submit that spelling once before entering stages.
func (c *Chain) independentKeys(data []byte, signal *lexicalSignal) (*lexicalSignal, []byte) {
	if len(data) == 0 {
		return nil, nil
	}
	ordered, custom := c.headDemand()
	if ordered {
		signal.keys.Collect(data)
	}
	if custom {
		return signal, data
	}
	return signal, nil
}

func (s *ModelStage) evaluateAcquired(v []float32, signal *lexicalSignal, external []byte, explain bool) (Prediction, bool) {
	m := s.Model
	if m == nil {
		return Prediction{IsOOD: true, Tier: TierBenign}, false
	}
	if m.lexical != nil && !m.usesOrderedKeys() && signal != nil {
		// Preserve lazy invocation and stage order for an application callback.
		var owned lexicalSignal
		signal = m.acquireApplicationResidual(external, &owned)
	}
	pred := m.predictAcquired(v, signal, explain, true, nil, nil)
	return pred, s.fastStop(v, pred)
}
