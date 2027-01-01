//go:build minirehs_regions

package secvec

import (
	"testing"
)

func publishEdge(t testing.TB, e *HTTPEdge, f edgeFixture) {
	t.Helper()
	var w HTTPRegionWorkspace
	defer w.Close()
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	v := f.approval.model.version
	if _, _, err := e.Seal(); err != ErrEdgeVersion {
		t.Fatal("exported shadow")
	}
	if r, err := e.DetectInto(f.raw, nil, &w); err != nil || !r.ShadowResolved || r.ShadowVersion != v {
		t.Fatal("shadow", v, err)
	}
	if err := e.Promote(v); err != nil {
		t.Fatal("promote", err)
	}
}
