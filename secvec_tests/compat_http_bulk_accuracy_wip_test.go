//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"context"
	"github.com/yaklang/secvec"
	"strings"
	"sync"
	"testing"
)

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
