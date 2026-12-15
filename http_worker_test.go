//go:build minirehs_regions

package secvec

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func workerConfig(t testing.TB) HTTPWorkerConfig {
	t.Helper()
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	return HTTPWorkerConfig{Version: 1, Detector: d, Multi: cfg, MaxRequestBytes: 1 << 20}
}

func workerPlan(t testing.TB, c HTTPWorkerConfig) *HTTPPlan {
	t.Helper()
	p, err := NewHTTPPlan(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTTPPlanLimits(t *testing.T) {
	cfg := workerConfig(t)
	for i, alter := range []func(*HTTPWorkerConfig){
		func(c *HTTPWorkerConfig) { c.Version = 0 },
		func(c *HTTPWorkerConfig) { c.Detector = &HTTPDetector{} },
		func(c *HTTPWorkerConfig) { c.MaxRequestBytes = 0 },
		func(c *HTTPWorkerConfig) { c.Multi.Limits.MaxRegions = 0 },
		func(c *HTTPWorkerConfig) { c.Multi.MaxDecodeBytes = 0 },
		func(c *HTTPWorkerConfig) { c.Multi.Limits.MaxBytes = 0 },
		func(c *HTTPWorkerConfig) { c.Multi.Selection.MaxK = 0 },
		func(c *HTTPWorkerConfig) { c.Multi.Selection.MinK = 300 },
		func(c *HTTPWorkerConfig) { c.Multi.ContentDecoded = true },
		func(c *HTTPWorkerConfig) { c.Representation = 100 },
		func(c *HTTPWorkerConfig) { c.Budget.RecordReserve = true },
		func(c *HTTPWorkerConfig) { c.RecycleBytes = -1 },
		func(c *HTTPWorkerConfig) { c.HeaderCache = 4097 },
	} {
		bad := cfg
		alter(&bad)
		if p, err := NewHTTPPlan(bad); p != nil || err == nil {
			t.Fatalf("unbounded plan %d", i)
		}
	}
}

func TestHTTPWorkerTransport(t *testing.T) {
	var w HTTPWorker
	defer w.Close()
	ctx := context.Background()
	cfg := workerConfig(t)
	const plain = "GET /?theme=green HTTP/1.1\r\nHost: local.invalid\r\n\r\n"
	const delimited = "POST / HTTP/1.1\r\nHost: local.invalid\r\nContent-Type: text/plain\r\n\r\ntea"
	const decoded = "POST / HTTP/1.1\r\nHost: local.invalid\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\ntea"
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
	for _, row := range []struct {
		msg     string
		form    HTTPRepresentation
		decoded bool
		want    HTTPStatus
	}{
		{plain, HTTPWire1, false, 0},
		{delimited, HTTPWire1, false, HTTPStatusIncomplete | HTTPStatusProtocolError},
		{delimited, HTTPRecord1, false, 0},
		{decoded, HTTPRecord1, false, HTTPStatusIncomplete | HTTPStatusDecodeError},
		{decoded, HTTPConverted2, true, 0},
		{decoded, HTTPConverted3, true, 0},
		{strings.Replace(decoded, "Length: 3", "Length: 4", 1), HTTPConverted2, true, HTTPStatusIncomplete | HTTPStatusProtocolError},
		{strings.Replace(plain, "1.1", "2.0", 1), HTTPConverted2, false, HTTPStatusIncomplete | HTTPStatusProtocolError},
		{strings.Replace(plain, "1.1", "3.0", 1), HTTPConverted3, false, HTTPStatusIncomplete | HTTPStatusProtocolError},
	} {
		cfg.Version++
		cfg.Representation = row.form
		cfg.Multi.ContentDecoded = row.decoded
		p := workerPlan(t, cfg)
		got, err := w.Inspect(ctx, p, []byte(row.msg), opts)
		if err != nil || !got.Ran || got.Version != cfg.Version || got.Advice.Status&row.want != row.want ||
			(row.want == 0) != (got.Advice.Status == 0) || (row.want != 0 && got.Advice.Action != HTTPReview) {
			t.Errorf("representation %d version %d %+v %v", row.form, cfg.Version, got, err)
		}
		for _, field := range w.workspace.out {
			if field.Name != "" {
				t.Fatal("pinned borrowed field name")
			}
		}
	}
}

func requireStop(t *testing.T, r HTTPObservation, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || r.Advice.Action != HTTPReview || r.Advice.Status&HTTPStatusIncomplete == 0 || r.Advice.WouldBlock() {
		t.Fatalf("invalid stop %+v %v want %v", r, err, want)
	}
}

func TestHTTPWorkerAdmission(t *testing.T) {
	var w HTTPWorker
	c := workerConfig(t)
	raw := []byte(shadowExample)
	c.MaxRequestBytes = len(raw)
	p := workerPlan(t, c)
	ctx := context.Background()
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
	a, err := w.Inspect(ctx, p, raw, opts)
	if err != nil || !a.Advice.WouldBlock() || !a.Ran || !a.Alert {
		t.Fatal(a, err)
	}
	for _, state := range []HTTPInputState{HTTPInputUnknown, HTTPInputPartial} {
		v, err := w.Inspect(ctx, p, raw, HTTPShadowOptions{Input: state})
		if err != nil || !v.Alert || v.Advice.WouldBlock() || v.Advice.Status&HTTPStatusUnknownContext == 0 {
			t.Fatal(v, err)
		}
	}
	x, err := w.Inspect(ctx, p, append(raw, ' '), opts)
	requireStop(t, x, err, ErrHTTPRequestLimit)
	if x.Ran || x.Stats.InputBytes > 0 || x.Advice.Status&HTTPStatusBudgetExceeded == 0 {
		t.Fatal(x)
	}
	x, err = w.Inspect(ctx, p, nil, opts)
	if err == nil || x.Ran || x.Advice.Issues&HTTPInputMissing == 0 || !x.Recycled {
		t.Fatal(x, err)
	}
	for _, plan := range []*HTTPPlan{nil, {}} {
		x, err = w.Inspect(ctx, plan, raw, opts)
		requireStop(t, x, err, ErrHTTPWorkerConfig)
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	x, err = w.Inspect(stop, p, raw, opts)
	requireStop(t, x, err, context.Canceled)
	if x.Ran {
		t.Fatal("canceled request entered scanner")
	}
	after := &inspectionContext{Context: ctx, onCheck: 3}
	x, err = w.Inspect(after, p, raw, opts)
	requireStop(t, x, err, context.DeadlineExceeded)
	if !x.Alert || !x.Ran || x.Advice.Basis != a.Advice.Basis {
		t.Fatal("late timeout lost findings")
	}
	b, err := w.Inspect(ctx, p, raw, opts)
	if err != nil || a != b {
		t.Fatal("cancellation contaminated the next request", err)
	}
	for i := 0; i < 2; i++ {
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	x, err = w.Inspect(ctx, p, raw, opts)
	requireStop(t, x, err, ErrHTTPWorkerClosed)
	if x.Advice.Status&HTTPStatusConfigurationError == 0 || x.Advice.Status&HTTPStatusModelError != 0 {
		t.Fatal("a closed worker is a lifecycle error", x)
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
	var w HTTPWorker
	p := workerPlan(t, workerConfig(t))
	raw := []byte(shadowExample)
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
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
	closed := w.Close()
	close(ctx.release)
	if !errors.Is(<-done, context.DeadlineExceeded) || !errors.Is(closed, ErrHTTPWorkerBusy) {
		t.Fatal("close or deadline during active scan")
	}
	requireStop(t, x, err, ErrHTTPWorkerBusy)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPWorkerPlanRetention(t *testing.T) {
	c := workerConfig(t)
	c.HeaderCache = 8
	p := workerPlan(t, c)
	c.Version = 2
	c.RecycleBytes = 96
	q := workerPlan(t, c)
	c.Version = 3
	c.RecycleBytes = 0
	c.RecycleFields = 1
	u := workerPlan(t, c)
	var w HTTPWorker
	defer w.Close()
	raw := []byte("GET /?x=1&y=2 HTTP/1.1\r\nUser-Agent: " + strings.Repeat("Browser", 20) + "\r\n\r\n")
	ctx := context.Background()
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
	for i, plan := range []*HTTPPlan{p, p, q, p, u, p} {
		r, err := w.Inspect(ctx, plan, raw, opts)
		if err != nil || !r.Ran || r.Recycled != (plan != p) || r.Version != plan.config.Version {
			t.Fatalf("pass %d %+v %v", i, r, err)
		}
		if r.Recycled {
			if w.workspace.scanner != nil || w.workspace.headers != nil || w.plan != nil {
				t.Fatal("oversize retained")
			}
		} else {
			_, hits, _ := w.workspace.HeaderCacheStats()
			if (hits > 0) != (i == 1) {
				t.Fatal("cache crossed a revision", i, hits)
			}
		}
	}
}

func TestHTTPWorkerSwap(t *testing.T) {
	a := workerConfig(t)
	p := workerPlan(t, a)
	b := a
	b.Version++
	b.MaxRequestBytes = 8
	q := workerPlan(t, b)
	var published atomic.Pointer[HTTPPlan]
	published.Store(p)
	var g sync.WaitGroup
	for j := 0; j < 5; j++ {
		g.Add(1)
		go func() {
			defer g.Done()
			var w HTTPWorker
			defer w.Close()
			raw := []byte(shadowExample)
			for i := 0; i < 60; i++ {
				selected := published.Load()
				r, err := w.Inspect(context.Background(), selected, raw, HTTPShadowOptions{Input: HTTPInputComplete})
				if r.Version != selected.config.Version || selected == p && (err != nil || !r.Advice.WouldBlock()) ||
					selected == q && (!errors.Is(err, ErrHTTPRequestLimit) || r.Advice.Action != HTTPReview) {
					t.Error("mixed plan versions", r, err)
					return
				}
				if i%2 == 0 {
					published.Store(q)
				} else {
					published.Store(p)
				}
			}
		}()
	}
	g.Wait()
}

func BenchmarkHTTPWorker(b *testing.B) {
	p := workerPlan(b, workerConfig(b))
	var w HTTPWorker
	defer w.Close()
	ctx := context.Background()
	raw := []byte("GET /?x=1&y=2 HTTP/1.1\r\nHost: demo.invalid\r\n\r\n")
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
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
