package secvec

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestPayloadWorkerLifecycle(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	rank, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	var w PayloadWorker
	defer w.Close()
	for i := 0; i < 3; i++ {
		for _, raw := range [][]byte{[]byte("report%20draft+copy"), nil, []byte(strings.Repeat("blue planet\n", 400)), {0, 255}, []byte("a longer normalized text")} {
			want, e := m.DetectPayload(raw)
			got, g := w.Detect(m, raw)
			if e != nil || g != nil || !reflect.DeepEqual(want, got) {
				t.Fatal("native", i, len(raw), e, g)
			}
			ref, truth, e := m.DetectPayloadSemanticResult(raw, rank)
			r, q, g := w.DetectSemanticResult(m, raw, rank)
			if e != nil || g != nil || !reflect.DeepEqual(ref, r) || q != truth {
				t.Fatal("semantic", i, len(raw), e, g)
			}
		}
		v, err := w.Detect(nil, []byte("bad model"))
		if err == nil || !v.Incomplete || !v.Review {
			t.Fatal("nil model")
		}
		r, _, err := w.DetectSemanticResult(m, []byte("text"), nil)
		if err == nil || r.Coverage.Complete || !r.Review {
			t.Fatal("nil ranker")
		}
	}
	if err := w.enter(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Detect(m, nil); !errors.Is(err, ErrPayloadWorkerBusy) {
		t.Fatal("overlap", err)
	}
	if _, _, err := w.DetectSemanticResult(m, nil, rank); !errors.Is(err, ErrPayloadWorkerBusy) {
		t.Fatal("semantic overlap", err)
	}
	if err := w.Close(); !errors.Is(err, ErrPayloadWorkerBusy) {
		t.Fatal("close busy", err)
	}
	w.state.Store(payloadReady)
	for _, worker := range []*PayloadWorker{&w, &w, nil, {}} {
		if err := worker.Close(); err != nil {
			t.Fatal(err)
		}
		v, err := worker.Detect(m, []byte("closed"))
		if !errors.Is(err, ErrPayloadWorkerClosed) || !v.Review || !v.Incomplete {
			t.Fatal("closed", err)
		}
		r, q, err := worker.DetectSemanticResult(m, []byte("closed"), rank)
		if !errors.Is(err, ErrPayloadWorkerClosed) || r.Coverage.InputBytes != 6 || r.Coverage.Complete || !r.Review || q.Available {
			t.Fatal("closed semantic", err)
		}
	}
}

func TestPayloadWorkerConcurrentModels(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	rank, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("report%2520name+draft")
	ref, truth, err := m.DetectPayloadSemanticResult(raw, rank)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var shared PayloadWorker
	defer shared.Close()
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var local PayloadWorker
			defer local.Close()
			for range 25 {
				for _, w := range []*PayloadWorker{&local, &shared} {
					r, q, err := w.DetectSemanticResult(m, raw, rank)
					if w == &shared && errors.Is(err, ErrPayloadWorkerBusy) {
						continue
					}
					if err != nil || !reflect.DeepEqual(r, ref) || truth != q {
						t.Errorf("worker divergence %v", err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}
