//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

func testEdge(t testing.TB, name string) *secvec.HTTPEdge {
	t.Helper()
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	e, err := secvec.NewHTTPEdge(name, [32]byte{7}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEdgeKnownRecordDoesNotNeedFeedback(t *testing.T) {
	e := testEdge(t, "prefs")
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	resolved := 0
	for i := 0; i < 64; i++ {
		r, o, err := e.CaptureInto(offline.EdgeControl(i), nil, &w)
		if r.Base.Resolution == secvec.HTTPResolvedMetadata {
			resolved++
		}
		if err != nil || r.Base.Incomplete || r.Base.Alert || r.Base.Review || o.Eligible() {
			t.Fatalf("control %d: alert=%t review=%t incomplete=%t eligible=%t err=%v",
				i, r.Base.Alert, r.Base.Review, r.Base.Incomplete, o.Eligible(), err)
		}
	}
	if resolved == 0 {
		t.Fatal("did not exercise the record proof")
	}
}

func controlFeedback(i int) secvec.EdgeFeedback {
	return secvec.EdgeFeedback{secvec.EdgeBenign, fmt.Sprint(i % 2), fmt.Sprint(i)}
}
