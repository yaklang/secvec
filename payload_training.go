//go:build secvec_training

package secvec

import "errors"

// WalkPayloadContext projects training observations without consulting
// any prediction, label or lexical model. Available only in training builds.
func WalkPayloadContext(raw []byte, emit func([payloadContextDim]float32) error) error {
	if len(raw) == 0 || emit == nil {
		return errors.New("secvec: missing payload or training output")
	}
	s := newPayloadStream(raw)
	defer s.close()
	for s.next() {
		if err := emit(contextInputs(&s.vector, &s.ws.sc.Stats, &s.sum)); err != nil {
			return err
		}
	}
	return s.err
}
