//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func TestEdgeDistribution(t *testing.T) {
	e := testEdge(t, "drift")
	l, _ := e.NewLearner(secvec.EdgeLimits{})
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if err := w.SetEdgeSampleLimit(8); err != nil {
		t.Fatal(err)
	}
	capture := func(q string) (secvec.EdgeObservation, int) {
		t.Helper()
		r, o, err := e.CaptureInto([]byte("GET /find?"+q+" HTTP/1.1\r\nHost: control.invalid\r\n\r\n"), nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < o.Fields(); i++ {
			pos, _ := o.Position(i)
			name := ""
			if pos < len(r.Base.Regions.Fields) {
				name = r.Base.Regions.Fields[pos].Name
			} else {
				name = r.Sampled[pos-len(r.Base.Regions.Fields)].Name
			}
			if name == "q" {
				return o, i
			}
		}
		t.Fatal("missing field")
		return o, -1
	}
	for j := 0; j < 8; j++ {
		o, _ := capture("q=fixture" + fmt.Sprint(10000+j*1000+17*j*j))
		if err := l.Feedback(o, controlFeedback(j)); err != nil && err != secvec.ErrEdgeDuplicate {
			t.Fatal(err)
		}
	}
	o, i := capture("q=a%20short%20label")
	_, known, err := l.Distribution(o, i)
	if err != nil || known.Count == 0 || !known.NewEncoding || known.NewPeerSet {
		t.Fatal(known, err)
	}
	if _, err = l.Observe(o); err != nil {
		t.Fatal(err)
	}
	seen, again, err := l.Distribution(o, i)
	if err != nil || seen.NewEncoding || known != again {
		t.Fatal("untrusted traffic changed trusted distribution")
	}
}
