//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

var projectionBounds = secvec.HTTPProjectionBounds()
var maxPendingRaw, maxPackedRegion = projectionBounds.Raw, projectionBounds.Packed

func eagerProjectionStats(t *testing.T, plan *ragel.ClosedActions, raw []byte) (stats ragel.StreamStats) {
	t.Helper()
	count := 0
	if err := plan.Scan(raw, func(a ragel.FlowActions) { stats = a.Statistics(); count++ }); err != nil || count != 1 {
		t.Fatalf("projection callbacks=%d err=%v", count, err)
	}
	return stats
}

func TestProjectionKeyRetentionLifetime(t *testing.T) {
	if maxPendingRaw != 768 || maxPackedRegion != 4*(maxPendingRaw-2) || projectionBounds.Terminal != maxPendingScalar || projectionBounds.Decimal != maxPendingDecimal {
		t.Fatal("projection limits changed", projectionBounds)
	}
	var r secvec.RetainedProjection
	var v secvec.PVec2x
	var dst [88]float32
	for _, n := range []int{-1, 0, 1, 257} {
		p := secvec.ProjectionKeys{Width: n}
		if r.Keep(&v, nil, &p) || r.Finish(&dst) || r != (secvec.RetainedProjection{}) {
			t.Fatal("invalid detached scalar size", n)
		}
	}
}
