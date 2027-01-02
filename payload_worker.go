package secvec

import (
	"errors"
	"sync/atomic"
)

var (
	ErrPayloadWorkerBusy   = errors.New("secvec: payload worker busy")
	ErrPayloadWorkerClosed = errors.New("secvec: payload worker closed")
)

const (
	payloadReady uint32 = iota
	payloadInUse
	payloadClosed
)

// PayloadWorker owns one reusable scan workspace. Its zero value is ready.
// Use one worker per lane, never copy it after first use, and call Close
// when done. Concurrent callers receive ErrPayloadWorkerBusy. Workers
// share the compiled rules and may share immutable models.
type PayloadWorker struct {
	state        atomic.Uint32
	session      FieldSession
	semanticRank *wholePayloadRank
	semanticObs  payloadStructureObserver
}

func (w *PayloadWorker) enter() error {
	if w == nil {
		return ErrPayloadWorkerClosed
	}
	if !w.state.CompareAndSwap(payloadReady, payloadInUse) {
		if w.state.Load() == payloadClosed {
			return ErrPayloadWorkerClosed
		}
		return ErrPayloadWorkerBusy
	}
	return nil
}

// Detect runs Model.DetectPayload with this worker's single-pass FieldSession.
func (w *PayloadWorker) Detect(m *Model, raw []byte) (PayloadDetection, error) {
	if err := w.enter(); err != nil {
		return PayloadDetection{Incomplete: true, Review: true}, err
	}
	defer w.state.Store(payloadReady)
	return m.detectPayloadUsing(raw, ContentOff, nil, nil, nil, &w.session)
}

// DetectSemanticResult runs Model.DetectPayloadSemanticResult using the
// same FieldSession. No observation may be used after a non-nil error.
func (w *PayloadWorker) DetectSemanticResult(m *Model, raw []byte, ranker *PayloadSemanticRankModel) (DetectionResult, PayloadSemanticRanking, error) {
	if err := w.enter(); err != nil {
		var r DetectionResult
		r.Coverage.InputBytes = len(raw)
		r.Review = true
		r.summarize()
		return r, PayloadSemanticRanking{}, err
	}
	defer w.state.Store(payloadReady)
	return m.payloadSemanticResult(raw, ranker, w)
}

// Close releases the session. A busy worker remains usable and must be
// closed after the call in progress. Closing an idle worker is idempotent.
func (w *PayloadWorker) Close() error {
	if w == nil {
		return nil
	}
	if !w.state.CompareAndSwap(payloadReady, payloadClosed) {
		if w.state.Load() == payloadClosed {
			return nil
		}
		return ErrPayloadWorkerBusy
	}
	w.session = FieldSession{}
	w.semanticRank = nil
	w.semanticObs = payloadStructureObserver{}
	return nil
}
