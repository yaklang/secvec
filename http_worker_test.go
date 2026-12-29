//go:build minirehs_regions

package secvec

import (
	"testing"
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
