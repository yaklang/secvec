//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func FuzzEdgeGate(f *testing.F) {
	e := testEdge(f, "fuzz")
	control := prepareEdge(f, e, secvec.EdgeIncremental, 1)
	publishEdge(f, e, control)
	f.Add(control.raw)
	f.Add([]byte(edgeAlert))
	f.Add([]byte("GET /prefs HTTP/1.1\r\nHost: control.invalid\r\n\r\n"))
	var w, ref secvec.HTTPRegionWorkspace
	f.Cleanup(func() { w.Close(); ref.Close() })
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 32768 {
			return
		}
		if err := ref.SetEdgeSampleLimit(len(b) % 33); err != nil {
			t.Fatal(err)
		}
		a, err := e.DetectInto(b, nil, &w)
		c, o, sampleErr := e.CaptureInto(b, nil, &ref)
		if (err != nil) != (sampleErr != nil) {
			t.Fatal("sampling error divergence")
		}
		if err != nil {
			return
		}
		if a.Base.Outcome != c.Base.Outcome || a.Base.Alert != c.Base.Alert || a.Base.Review != c.Base.Review || a.Base.Incomplete != c.Base.Incomplete ||
			a.Base.Regions.Stats != c.Base.Regions.Stats || a.Base.Evidence != c.Base.Evidence || a.Base.Signals != c.Base.Signals ||
			a.Resolved != c.Resolved || a.Resolved != control.candidate.WouldResolve(o) {
			t.Fatal("serving and sampling diverged")
		}
		if a.Resolved && (!o.Eligible() || a.Base.Outcome != secvec.HTTPReviewPending || a.Base.Alert || a.Base.Incomplete || a.Base.Signals != 0 ||
			a.Base.Regions.CoverageIssues() != 0 || a.Base.Evidence.Kind != 0 || a.Base.ReviewFields != 1) {
			t.Fatal("protected evidence released")
		}
	})
}
