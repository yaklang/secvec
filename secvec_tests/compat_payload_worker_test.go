package secvec_tests

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPayloadWorkerConcurrentModels(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	rank, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("report%2520name+draft")
	ref, truth, err := m.DetectPayloadSemanticResult(raw, rank)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var shared secvec.PayloadWorker
	defer shared.Close()
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var local secvec.PayloadWorker
			defer local.Close()
			for range 25 {
				for _, w := range []*secvec.PayloadWorker{&local, &shared} {
					r, q, err := w.DetectSemanticResult(m, raw, rank)
					if w == &shared && errors.Is(err, secvec.ErrPayloadWorkerBusy) {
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
