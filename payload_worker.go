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
	state atomic.Uint32
	ws    *embedWorkspace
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
	if w.ws == nil {
		sc, err := getRulesEngine().prog.NewScratch()
		if err != nil {
			w.state.Store(payloadReady)
			return err
		}
		w.ws = &embedWorkspace{sc: sc}
	}
	return nil
}

// Detect runs Model.DetectPayload with this worker's workspace.
func (w *PayloadWorker) Detect(m *Model, raw []byte) (PayloadDetection, error) {
	if err := w.enter(); err != nil {
		return PayloadDetection{Incomplete: true, Review: true}, err
	}
	defer w.state.Store(payloadReady)
	return m.detectPayloadUsing(raw, ContentOff, nil, nil, nil, w.ws)
}

// DetectSemanticResult runs Model.DetectPayloadSemanticResult using the
// same workspace. No observation may be used after a non-nil error.
func (w *PayloadWorker) DetectSemanticResult(m *Model, raw []byte, ranker *PayloadSemanticRankModel) (DetectionResult, PayloadSemanticRanking, error) {
	if err := w.enter(); err != nil {
		var r DetectionResult
		r.Coverage.InputBytes = len(raw)
		r.Review = true
		r.summarize()
		return r, PayloadSemanticRanking{}, err
	}
	defer w.state.Store(payloadReady)
	return m.payloadSemanticResult(raw, ranker, w.ws)
}

// Close releases the scratch. A busy worker remains usable and must be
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
	if w.ws != nil {
		sc := w.ws.sc
		w.ws = nil
		return sc.Close()
	}
	return nil
}
