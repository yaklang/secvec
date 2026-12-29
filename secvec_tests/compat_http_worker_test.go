//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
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

func TestHTTPWorkerTransport(t *testing.T) {
	var w secvec.HTTPWorker
	defer w.Close()
	ctx := context.Background()
	cfg := workerConfig(t)
	const plain = "GET /?theme=green HTTP/1.1\r\nHost: local.invalid\r\n\r\n"
	const delimited = "POST / HTTP/1.1\r\nHost: local.invalid\r\nContent-Type: text/plain\r\n\r\ntea"
	const decoded = "POST / HTTP/1.1\r\nHost: local.invalid\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\ntea"
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	for _, row := range []struct {
		msg     string
		form    secvec.HTTPRepresentation
		decoded bool
		want    secvec.HTTPStatus
	}{
		{plain, secvec.HTTPWire1, false, 0},
		{delimited, secvec.HTTPWire1, false, secvec.HTTPStatusIncomplete | secvec.HTTPStatusProtocolError},
		{delimited, secvec.HTTPRecord1, false, 0},
		{decoded, secvec.HTTPRecord1, false, secvec.HTTPStatusIncomplete | secvec.HTTPStatusDecodeError},
		{decoded, secvec.HTTPConverted2, true, 0},
		{decoded, secvec.HTTPConverted3, true, 0},
		{strings.Replace(decoded, "Length: 3", "Length: 4", 1), secvec.HTTPConverted2, true, secvec.HTTPStatusIncomplete | secvec.HTTPStatusProtocolError},
		{strings.Replace(plain, "1.1", "2.0", 1), secvec.HTTPConverted2, false, secvec.HTTPStatusIncomplete | secvec.HTTPStatusProtocolError},
		{strings.Replace(plain, "1.1", "3.0", 1), secvec.HTTPConverted3, false, secvec.HTTPStatusIncomplete | secvec.HTTPStatusProtocolError},
	} {
		cfg.Version++
		cfg.Representation = row.form
		cfg.Multi.ContentDecoded = row.decoded
		p := workerPlan(t, cfg)
		got, err := w.Inspect(ctx, p, []byte(row.msg), opts)
		if err != nil || !got.Ran || got.Version != cfg.Version || got.Advice.Status&row.want != row.want ||
			(row.want == 0) != (got.Advice.Status == 0) || (row.want != 0 && got.Advice.Action != secvec.HTTPReview) {
			t.Errorf("representation %d version %d %+v %v", row.form, cfg.Version, got, err)
		}
		if state, err := w.Retention(); err != nil || state.BorrowedNames != 0 {
			t.Fatal("pinned borrowed field name")
		}
	}
}

func requireStop(t *testing.T, r secvec.HTTPObservation, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || r.Advice.Action != secvec.HTTPReview || r.Advice.Status&secvec.HTTPStatusIncomplete == 0 || r.Advice.WouldBlock() {
		t.Fatalf("invalid stop %+v %v want %v", r, err, want)
	}
}

func TestHTTPWorkerAdmission(t *testing.T) {
	var w secvec.HTTPWorker
	c := workerConfig(t)
	raw := []byte(shadowExample)
	c.MaxRequestBytes = len(raw)
	p := workerPlan(t, c)
	ctx := context.Background()
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	a, err := w.Inspect(ctx, p, raw, opts)
	if err != nil || !a.Advice.WouldBlock() || !a.Ran || !a.Alert {
		t.Fatal(a, err)
	}
	for _, state := range []secvec.HTTPInputState{secvec.HTTPInputUnknown, secvec.HTTPInputPartial} {
		v, err := w.Inspect(ctx, p, raw, secvec.HTTPShadowOptions{Input: state})
		if err != nil || !v.Alert || v.Advice.WouldBlock() || v.Advice.Status&secvec.HTTPStatusUnknownContext == 0 {
			t.Fatal(v, err)
		}
	}
	x, err := w.Inspect(ctx, p, append(raw, ' '), opts)
	requireStop(t, x, err, secvec.ErrHTTPRequestLimit)
	if x.Ran || x.Stats.InputBytes > 0 || x.Advice.Status&secvec.HTTPStatusBudgetExceeded == 0 {
		t.Fatal(x)
	}
	x, err = w.Inspect(ctx, p, nil, opts)
	if err == nil || x.Ran || x.Advice.Issues&secvec.HTTPInputMissing == 0 || !x.Recycled {
		t.Fatal(x, err)
	}
	for _, plan := range []*secvec.HTTPPlan{nil, {}} {
		x, err = w.Inspect(ctx, plan, raw, opts)
		requireStop(t, x, err, secvec.ErrHTTPWorkerConfig)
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
	requireStop(t, x, err, secvec.ErrHTTPWorkerClosed)
	if x.Advice.Status&secvec.HTTPStatusConfigurationError == 0 || x.Advice.Status&secvec.HTTPStatusModelError != 0 {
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
	var w secvec.HTTPWorker
	defer w.Close()
	raw := []byte("GET /?x=1&y=2 HTTP/1.1\r\nUser-Agent: " + strings.Repeat("Browser", 20) + "\r\n\r\n")
	ctx := context.Background()
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	for i, plan := range []*secvec.HTTPPlan{p, p, q, p, u, p} {
		r, err := w.Inspect(ctx, plan, raw, opts)
		if err != nil || !r.Ran || r.Recycled != (plan != p) || r.Version != plan.Version() {
			t.Fatalf("pass %d %+v %v", i, r, err)
		}
		state, err := w.Retention()
		if err != nil {
			t.Fatal(err)
		}
		if r.Recycled {
			if state.Scanner || state.HeaderCache || state.Version != 0 {
				t.Fatal("oversize retained")
			}
		} else {
			hits := state.Hits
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
	var published atomic.Pointer[secvec.HTTPPlan]
	published.Store(p)
	var g sync.WaitGroup
	for j := 0; j < 5; j++ {
		g.Add(1)
		go func() {
			defer g.Done()
			var w secvec.HTTPWorker
			defer w.Close()
			raw := []byte(shadowExample)
			for i := 0; i < 60; i++ {
				selected := published.Load()
				r, err := w.Inspect(context.Background(), selected, raw, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
				if r.Version != selected.Version() || selected == p && (err != nil || !r.Advice.WouldBlock()) ||
					selected == q && (!errors.Is(err, secvec.ErrHTTPRequestLimit) || r.Advice.Action != secvec.HTTPReview) {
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
