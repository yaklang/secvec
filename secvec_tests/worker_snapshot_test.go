//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPWorkerSnapshotLifecycle(t *testing.T) {
	var absent *secvec.HTTPWorker
	if _, err := absent.Retention(); !errors.Is(err, secvec.ErrHTTPWorkerConfig) {
		t.Fatalf("nil worker: %v", err)
	}
	var w secvec.HTTPWorker
	defer w.Close()
	if state, err := w.Retention(); err != nil || state != (secvec.HTTPWorkerRetention{}) {
		t.Fatalf("initial state %+v %v", state, err)
	}
	cfg := workerConfig(t)
	cfg.HeaderCache = 8
	p := workerPlan(t, cfg)
	if p.Version() != cfg.Version {
		t.Fatal("version changed")
	}
	r, err := w.Inspect(context.Background(), p, []byte("GET /items?size=2 HTTP/1.1\r\nHost: example.invalid\r\nUser-Agent: Example/1.0\r\n\r\n"), secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
	if err != nil || !r.Ran {
		t.Fatal(err)
	}
	state, err := w.Retention()
	if err != nil || state.Version != cfg.Version || !state.HeaderCache || state.BorrowedNames != 0 {
		t.Fatalf("retained state %+v %v", state, err)
	}
	if again, err := w.Retention(); err != nil || again != state {
		t.Fatal("inspection changed retention")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if state, err := w.Retention(); !errors.Is(err, secvec.ErrHTTPWorkerClosed) || state != (secvec.HTTPWorkerRetention{}) {
		t.Fatalf("closed state %+v %v", state, err)
	}
}

func TestIdentifierReadoutDetached(t *testing.T) {
	_, cfg, w := screenWorker(t)
	detector, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	raw := []byte("GET /items?ProductSKU=2&item.display.Name=blue HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
	if _, err := detector.DetectInto(raw, cfg, nil, w); err != nil {
		t.Fatal(err)
	}
	summary, fields := w.IdentifierProjectionsInto(nil)
	if summary.Fields != 2 || len(fields) == 0 || summary.Bytes == 0 {
		t.Fatalf("missing identifiers %+v %d", summary, len(fields))
	}
	saved := append([]secvec.HTTPIdentifierProjection(nil), fields...)
	clear(fields)
	again, fields := w.IdentifierProjectionsInto(fields)
	if summary != again || !reflect.DeepEqual(fields, saved) {
		t.Fatal("readout aliases workspace")
	}
	if _, err := detector.DetectInto([]byte("GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, w); err != nil {
		t.Fatal(err)
	}
	empty, next := w.IdentifierProjectionsInto(nil)
	if empty.Fields != 0 || len(next) != 0 || !reflect.DeepEqual(fields, saved) {
		t.Fatalf("stale identifiers %+v %d", empty, len(next))
	}
}
