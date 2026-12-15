//go:build minirehs_regions

// Command 10_workers shares a read-only plan. Every lane owns one workspace
// through its HTTPWorker. The producer owns and closes the bounded queue.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

type totals struct {
	ran, reviews, gaps, failures int
	closeErr                     error
}

func inspect(plan *sv.HTTPPlan, jobs <-chan []byte) totals {
	var w sv.HTTPWorker
	var t totals
	for raw := range jobs {
		r, err := w.Inspect(context.Background(), plan, raw, sv.HTTPShadowOptions{Input: sv.HTTPInputComplete})
		if r.Ran {
			t.ran++
		}
		if r.Advice.Action == sv.HTTPReview {
			t.reviews++
		}
		if r.Advice.Status&sv.HTTPStatusIncomplete != 0 {
			t.gaps++
		}
		if err != nil {
			t.failures++
		}
	}
	t.closeErr = w.Close()
	return t
}

func main() {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		log.Fatal(err)
	}
	plan, err := sv.NewHTTPPlan(sv.HTTPWorkerConfig{
		Version: 1, Detector: d, Multi: cfg, Representation: sv.HTTPWire1,
		MaxRequestBytes: 1 << 20, RecycleBytes: 256 << 10, RecycleFields: 256,
	})
	if err != nil {
		log.Fatal(err)
	}

	const lanes = 4
	jobs := make(chan []byte, 2*lanes)
	done := make(chan totals, lanes)
	for i := 0; i < lanes; i++ {
		go func() { done <- inspect(plan, jobs) }()
	}
	// This offline producer waits for space. A live tap must track overload
	// separately and keep the input immutable while the worker is using it.
	for i := 0; i < 100; i++ {
		jobs <- []byte("GET /catalog?page=2 HTTP/1.1\r\nHost: shop.invalid\r\n\r\n")
	}
	close(jobs)
	var all totals
	for i := 0; i < lanes; i++ {
		t := <-done
		all.ran += t.ran
		all.reviews += t.reviews
		all.gaps += t.gaps
		all.failures += t.failures
		all.closeErr = errors.Join(all.closeErr, t.closeErr)
	}
	fmt.Printf("ran=%d advice_review=%d incomplete=%d failures=%d\n", all.ran, all.reviews, all.gaps, all.failures)
	if all.closeErr != nil {
		log.Fatal(all.closeErr)
	}
	if all.failures > 0 {
		log.Fatal("inspection errors")
	}
}
