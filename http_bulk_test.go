//go:build minirehs_regions

package secvec

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func bulkConfig(t *testing.T) HTTPWorkerConfig {
	c := workerConfig(t)
	c.Multi.Limits.MaxBytes, c.Multi.MaxDecodeBytes = 512, 512
	c.Budget = HTTPByteBudget{StandardBytes: 64, RecordReserve: true}
	return c
}

func bulkRequest(media, body string) []byte {
	return []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body))
}

func TestHTTPBulkPlanLimits(t *testing.T) {
	for i, alter := range []func(*HTTPWorkerConfig){
		func(c *HTTPWorkerConfig) { c.Budget = HTTPByteBudget{} },
		func(c *HTTPWorkerConfig) { c.Multi.MaxDecodeBytes = 64 },
		func(c *HTTPWorkerConfig) { c.Multi.Limits.MaxBytes = 32 },
		func(c *HTTPWorkerConfig) { c.Detector = nil },
	} {
		c := bulkConfig(t)
		alter(&c)
		if p, err := NewHTTPPlanWithBulkLimit(c, 1); p != nil || err == nil {
			t.Fatalf("accepted invalid plan %d", i)
		}
	}
	for _, n := range []int{-1, 0} {
		if p, err := NewHTTPPlanWithBulkLimit(bulkConfig(t), n); p != nil || err == nil {
			t.Fatal("accepted invalid concurrency limit", n)
		}
	}
}

func TestHTTPBulkAdmission(t *testing.T) {
	c := bulkConfig(t)
	p, err := NewHTTPPlanWithBulkLimit(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	unlimited := workerPlan(t, c)
	c.Multi.MaxDecodeBytes, c.Multi.Limits.MaxBytes = 64, 64
	c.Budget = HTTPByteBudget{}
	standard := workerPlan(t, c)
	var w, ref HTTPWorker
	defer w.Close()
	defer ref.Close()
	opts := HTTPShadowOptions{Input: HTTPInputComplete, Scores: true}
	scan := func(w *HTTPWorker, p *HTTPPlan, b []byte) HTTPObservation {
		t.Helper()
		o, err := w.Inspect(context.Background(), p, b, opts)
		if err != nil || !o.Ran {
			t.Fatal(o, err)
		}
		return o
	}
	v := strings.Repeat("x", 48)
	large := bulkRequest("text/plain", v+v)
	record := bulkRequest("application/json", `{"a":"`+v+`","b":"`+v+`"}`)
	sibling := bulkRequest("application/x-www-form-urlencoded", "a="+v+"&b="+v+"&ref=a.oastify.com")
	for _, raw := range [][]byte{large, record, sibling} {
		want := scan(&ref, unlimited, raw)
		if got := scan(&w, p, raw); got != want || got.Stats.Incomplete || len(p.bulkSlots) != 0 {
			t.Fatal("unexpected reserve result", got, want)
		}
	}
	// Hold a real reservation until the first batch releases its input.
	var holder HTTPRegionWorkspace
	holder.budget = httpRegionBudget{bulkSlots: p.bulkSlots, maxBytes: 64, bulkLimit: 512, decodeBytes: 64}
	holder.frame.batch.regions = &holder.budget
	holder.frame.batch.admitBulkBody(96, false)
	if len(p.bulkSlots) != 1 {
		t.Fatal("first reservation missing")
	}
	for _, raw := range [][]byte{large, record, sibling} {
		want := scan(&ref, standard, raw)
		want.Stats.Issues |= HTTPBulkBusy
		want.Advice.Issues |= HTTPBulkBusy
		got := scan(&w, p, raw)
		if got != want || got.Advice.Action != HTTPReview || !got.Stats.Incomplete ||
			got.Advice.Status&HTTPStatusBudgetExceeded == 0 || got.Advice.Issues&HTTPPayloadLimit == 0 {
			t.Fatal("busy scan changed standard coverage", got, want)
		}
	}
	if got := scan(&w, p, sibling); !got.Alert || got.Advice.Behavior != HTTPBehaviorCallback {
		t.Fatal("busy scan lost independent sibling evidence", got)
	}
	// Large syntax overhead alone never forces REVIEW. A body over the
	// hard cap would have been omitted even if a slot were free.
	for _, raw := range [][]byte{
		bulkRequest("text/plain", "abc"),
		bulkRequest("application/json", `{"a":`+strings.Repeat(" ", 80)+`"x"}`),
		bulkRequest("text/plain", strings.Repeat("x", 513)),
	} {
		if got, want := scan(&w, p, raw), scan(&ref, unlimited, raw); got != want {
			t.Fatal("ineligible or complete scan affected by contention", got, want)
		}
	}
	if got := scan(&w, unlimited, large); got.Stats.Incomplete || len(p.bulkSlots) != 1 {
		t.Fatal("rotation crossed plan limits", got)
	}
	holder.releaseInput()
	if got := scan(&w, p, large); got.Stats.Incomplete || len(p.bulkSlots) != 0 {
		t.Fatal("reserve not restored", got)
	}
}

func TestHTTPBulkConcurrentWorkers(t *testing.T) {
	c := bulkConfig(t)
	c.RecycleBytes = 128
	p, err := NewHTTPPlanWithBulkLimit(c, 2)
	if err != nil {
		t.Fatal(err)
	}
	raw := bulkRequest("text/plain", strings.Repeat("x", 200))
	var group sync.WaitGroup
	for range 6 {
		group.Add(1)
		go func() {
			defer group.Done()
			var w HTTPWorker
			defer w.Close()
			for range 6 {
				o, _, err := w.InspectBusiness(context.Background(), p, raw, HTTPShadowOptions{Input: HTTPInputComplete})
				if err != nil || !o.Ran || !o.Recycled || o.Stats.Incomplete && (o.Advice.Action != HTTPReview ||
					o.Advice.Issues != HTTPBulkBusy|HTTPPayloadLimit) || !o.Stats.Incomplete && o.Stats.PayloadBytes != 200 {
					t.Error(o, err)
					return
				}
			}
		}()
	}
	group.Wait()
	if len(p.bulkSlots) != 0 {
		t.Fatal("leaked reservation")
	}
}
