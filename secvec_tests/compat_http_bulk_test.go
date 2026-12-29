//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/yaklang/secvec"
)

func bulkConfig(t *testing.T) secvec.HTTPWorkerConfig {
	c := workerConfig(t)
	c.Multi.Limits.MaxBytes, c.Multi.MaxDecodeBytes = 512, 512
	c.Budget = secvec.HTTPByteBudget{StandardBytes: 64, RecordReserve: true}
	return c
}

func bulkRequest(media, body string) []byte {
	return []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body))
}

func TestHTTPBulkPlanLimits(t *testing.T) {
	for i, alter := range []func(*secvec.HTTPWorkerConfig){
		func(c *secvec.HTTPWorkerConfig) { c.Budget = secvec.HTTPByteBudget{} },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.MaxDecodeBytes = 64 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.Limits.MaxBytes = 32 },
		func(c *secvec.HTTPWorkerConfig) { c.Detector = nil },
	} {
		c := bulkConfig(t)
		alter(&c)
		if p, err := secvec.NewHTTPPlanWithBulkLimit(c, 1); p != nil || err == nil {
			t.Fatalf("accepted invalid plan %d", i)
		}
	}
	for _, n := range []int{-1, 0} {
		if p, err := secvec.NewHTTPPlanWithBulkLimit(bulkConfig(t), n); p != nil || err == nil {
			t.Fatal("accepted invalid concurrency limit", n)
		}
	}
}

func TestHTTPBulkConcurrentWorkers(t *testing.T) {
	c := bulkConfig(t)
	c.RecycleBytes = 128
	p, err := secvec.NewHTTPPlanWithBulkLimit(c, 2)
	if err != nil {
		t.Fatal(err)
	}
	raw := bulkRequest("text/plain", strings.Repeat("x", 200))
	var group sync.WaitGroup
	for range 6 {
		group.Add(1)
		go func() {
			defer group.Done()
			var w secvec.HTTPWorker
			defer w.Close()
			for range 6 {
				o, _, err := w.InspectBusiness(context.Background(), p, raw, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
				if err != nil || !o.Ran || !o.Recycled || o.Stats.Incomplete && (o.Advice.Action != secvec.HTTPReview ||
					o.Advice.Issues != secvec.HTTPBulkBusy|secvec.HTTPPayloadLimit) || !o.Stats.Incomplete && o.Stats.PayloadBytes != 200 {
					t.Error(o, err)
					return
				}
			}
		}()
	}
	group.Wait()
	if p.BulkInUse() != 0 {
		t.Fatal("leaked reservation")
	}
}
