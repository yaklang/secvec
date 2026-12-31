package secvec

import "github.com/yaklang/secvec/vecplan"

// An empty spelling, an empty key sequence and a zero residual are three
// different inputs. Only the empty spelling selects vector calibration.
// No source, decoder, or borrowing handle can enter the classifier here.
type lexicalSignal struct {
	keys   vecplan.LexicalKeys
	custom [64]float32
}

func (m *Model) usesOrderedKeys() bool {
	if m == nil {
		return false
	}
	_, ok := m.lexical.(*quantizedLexical)
	return ok
}

// Only application-supplied projectors have the original byte contract.
// They are invoked once at acquisition. Built-in heads take the keys
// already emitted by the column, including an explicitly empty sequence.
func (m *Model) acquireApplicationResidual(src []byte, signal *lexicalSignal) *lexicalSignal {
	if len(src) == 0 {
		return nil
	}
	signal.keys.Count = 0
	signal.custom = [64]float32{}
	if m != nil && m.lexical != nil && !m.usesOrderedKeys() && m.logitFusion && m.DeepV3 != nil && m.DeepV3.OutClasses > 0 && m.DeepV3.Hidden1 > 0 && m.DeepV3.Hidden2 > 0 {
		addCustomResidual(m.lexical, src, &signal.custom, minInt(m.DeepV3.OutClasses, len(m.Classes)))
	}
	return signal
}

func (m *Model) predictPayloadInput(src []byte, explain bool) Prediction {
	r := payloadColumns.Get().(*payloadColumn)
	r.ordered = m.usesOrderedKeys()
	signal := m.acquireApplicationResidual(src, &r.signal)
	row, err := r.project(src, SensitivityBalanced, false)
	r.ordered = false
	if err != nil {
		payloadColumns.Put(r)
		return unavailablePrediction()
	}
	result := m.predictAcquired(row[:], signal, explain, true, nil, nil)
	payloadColumns.Put(r)
	return result
}
