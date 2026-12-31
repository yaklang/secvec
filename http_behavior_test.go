//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestSupplementaryHTTPProofPrecedence(t *testing.T) {
	for _, first := range []bool{true, false} {
		var proofs argumentProofOrder
		hint := func() {
			proofs.merge(HTTPBehaviorEvidence{Index: 2, Location: LocBody, Kind: HTTPBehaviorServerScript, Track: ragel.TrackRaw}, HTTPBasisUnknown, true)
		}
		if first {
			hint()
		}
		proofs.merge(HTTPBehaviorEvidence{Index: 1, Location: LocQuery, Kind: HTTPBehaviorSQL, Track: ragel.TrackDecoded}, HTTPBasisPredicate, true)
		if !first {
			hint()
		}
		want := HTTPBehaviorEvidence{Kind: HTTPBehaviorSQL, Track: ragel.TrackDecoded, Index: 1, Location: LocQuery}
		if proofs.Evidence != want || proofs.Basis != HTTPBasisPredicate {
			t.Fatalf("hint first %t changed evidence %+v or basis %v", first, proofs.Evidence, proofs.Basis)
		}
		if h := proofs.Hint; h.Kind != HTTPBehaviorServerScript || h.Location != LocBody || h.Index != 2 {
			t.Fatalf("missing field-local fallback %+v", h)
		}
	}
}
