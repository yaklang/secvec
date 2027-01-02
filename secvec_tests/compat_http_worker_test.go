//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"errors"

	"testing"
	"time"

	"github.com/yaklang/secvec"
)

func workerConfig(t testing.TB) secvec.HTTPWorkerConfig {
	t.Helper()
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	return secvec.HTTPWorkerConfig{Version: 1, Detector: d, Multi: cfg, MaxRequestBytes: 1 << 20}
}

func workerPlan(t testing.TB, c secvec.HTTPWorkerConfig) *secvec.HTTPPlan {
	t.Helper()
	p, err := secvec.NewHTTPPlan(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTTPPlanLimits(t *testing.T) {
	cfg := workerConfig(t)
	for i, alter := range []func(*secvec.HTTPWorkerConfig){
		func(c *secvec.HTTPWorkerConfig) { c.Version = 0 },
		func(c *secvec.HTTPWorkerConfig) { c.Detector = &secvec.HTTPDetector{} },
		func(c *secvec.HTTPWorkerConfig) { c.MaxRequestBytes = 0 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.Limits.MaxRegions = 0 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.MaxDecodeBytes = 0 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.Limits.MaxBytes = 0 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.Selection.MaxK = 0 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.Selection.MinK = 300 },
		func(c *secvec.HTTPWorkerConfig) { c.Multi.ContentDecoded = true },
		func(c *secvec.HTTPWorkerConfig) { c.Representation = 100 },
		func(c *secvec.HTTPWorkerConfig) { c.Budget.RecordReserve = true },
		func(c *secvec.HTTPWorkerConfig) { c.RecycleBytes = -1 },
		func(c *secvec.HTTPWorkerConfig) { c.HeaderCache = 4097 },
	} {
		bad := cfg
		alter(&bad)
		if p, err := secvec.NewHTTPPlan(bad); p != nil || err == nil {
			t.Fatalf("unbounded plan %d", i)
		}
	}
}

func requireStop(t *testing.T, r secvec.HTTPObservation, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || r.Advice.Action != secvec.HTTPReview || r.Advice.Status&secvec.HTTPStatusIncomplete == 0 || r.Advice.WouldBlock() {
		t.Fatalf("invalid stop %+v %v want %v", r, err, want)
	}
}

// A deterministic barrier exercises both cancellation boundaries without
// relying on the duration of an individual scan.
type inspectionContext struct {
	context.Context
	checks, onCheck  int
	entered, release chan struct{}
}

func (c *inspectionContext) Err() error {
	c.checks++
	if c.checks == c.onCheck {
		if c.entered != nil {
			close(c.entered)
			<-c.release
		}
		return context.DeadlineExceeded
	}
	return nil
}

func TestHTTPWorkerContention(t *testing.T) {
	var w secvec.HTTPWorker
	p := workerPlan(t, workerConfig(t))
	raw := []byte(shadowExample)
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	ctx := &inspectionContext{Context: context.Background(), onCheck: 2, entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, err := w.Inspect(ctx, p, raw, opts); done <- err }()
	select {
	case <-ctx.entered:
	case err := <-done:
		t.Fatal("worker returned before barrier", err)
	case <-time.After(5 * time.Second):
		close(ctx.release)
		t.Fatal("worker did not reach barrier")
	}
	x, err := w.Inspect(context.Background(), p, raw, opts)
	snapshot, readErr := w.Retention()
	closed := w.Close()
	close(ctx.release)
	if !errors.Is(readErr, secvec.ErrHTTPWorkerBusy) || snapshot != (secvec.HTTPWorkerRetention{}) {
		t.Error("active worker exposed state")
	}
	if !errors.Is(<-done, context.DeadlineExceeded) || !errors.Is(closed, secvec.ErrHTTPWorkerBusy) {
		t.Fatal("close or deadline during active scan")
	}
	requireStop(t, x, err, secvec.ErrHTTPWorkerBusy)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkHTTPWorker(b *testing.B) {
	p := workerPlan(b, workerConfig(b))
	var w secvec.HTTPWorker
	defer w.Close()
	ctx := context.Background()
	raw := []byte("GET /?x=1&y=2 HTTP/1.1\r\nHost: demo.invalid\r\n\r\n")
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	if _, err := w.Inspect(ctx, p, raw, opts); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Inspect(ctx, p, raw, opts); err != nil {
			b.Fatal(err)
		}
	}
}
