//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestSupplementaryHTTPProofPrecedence(t *testing.T) {
	for _, first := range []bool{true, false} {
		var w HTTPRegionWorkspace
		w.values.shadowing = true
		hint := func() {
			w.recordFieldProof(2, LocBody, HTTPBehaviorServerScript, ragel.TrackRaw)
		}
		if first {
			hint()
		}
		w.recordFieldProof(1, LocQuery, HTTPBehaviorSQL, ragel.TrackDecoded)
		w.values.basis = HTTPBasisPredicate
		if !first {
			hint()
		}
		want := HTTPBehaviorEvidence{Kind: HTTPBehaviorSQL, Track: ragel.TrackDecoded, Index: 1, Location: LocQuery}
		if w.context.evidence != want || w.values.basis != HTTPBasisPredicate {
			t.Fatalf("hint first %t changed evidence %+v or basis %v", first, w.context.evidence, w.values.basis)
		}
		if h := w.context.fieldHint; h.Kind != HTTPBehaviorServerScript || h.Location != LocBody || h.Index != 2 {
			t.Fatalf("missing field-local fallback %+v", h)
		}
	}
}
