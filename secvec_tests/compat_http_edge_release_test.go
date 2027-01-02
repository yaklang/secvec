//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func publishEdge(t testing.TB, e *secvec.HTTPEdge, f edgeFixture) {
	t.Helper()
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	v := f.approval.Version()
	if _, _, err := e.Seal(); err != secvec.ErrEdgeVersion {
		t.Fatal("exported shadow")
	}
	if r, err := e.DetectInto(f.raw, nil, &w); err != nil || !r.ShadowResolved || r.ShadowVersion != v {
		t.Fatal("shadow", v, err)
	}
	if err := e.Promote(v); err != nil {
		t.Fatal("promote", err)
	}
}
