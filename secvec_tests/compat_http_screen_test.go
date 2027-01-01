//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func screenWorker(t *testing.T) (*secvec.HTTPFilter, secvec.HTTPMultiConfig, *secvec.HTTPRegionWorkspace) {
	t.Helper()
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	t.Cleanup(func() { w.Close() })
	return f, cfg, w
}
