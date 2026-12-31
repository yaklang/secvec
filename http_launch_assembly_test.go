//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestControlBoundaryCarriers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"192.0.2.81\u2029pwd", "nslookup example.invalid && pwd", "ＮＳlookup example.invalid && pwd", "192.0.2.81\bpwd"} {
		for i, b := range scalarRequests(v)[:4] {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorCommand {
				t.Errorf("%q #%d alert %v evidence %+v err %v", v, i, r.Alert, r.Evidence, err)
			}
		}
	}
	for _, v := range []string{"label\\bitem", "label\\fitem", "label\\u0008item", "label\\u000citem"} {
		var buf [96]byte
		data, tags, valid := jsonFieldPlan.Decode(buf[:0], []byte(v), nil)
		if _, ok := jsonFieldResult(data, tags, valid, true); ok {
			t.Errorf("unsafe benign exemption for %q", v)
		}
		if _, ok := jsonFieldResult(data, tags, valid, false); !ok {
			t.Errorf("lost JSON control %q", v)
		}
	}
}
