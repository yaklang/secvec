//go:build minirehs_regions

package secvec

import (
	"testing"
)

func multiDefaults(t testing.TB) (*HTTPMultiModel, HTTPMultiConfig) {
	t.Helper()
	m, err := DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatal(err)
	}
	return m, cfg
}
