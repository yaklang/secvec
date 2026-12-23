//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"
)

func TestMemberObservationTraceParity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref HTTPRegionWorkspace
	defer ref.Close()
	for _, tc := range []struct {
		body string
		kind HTTPBehavior
	}{
		{`{"data":{"role":"reader","role":"root"}}`, HTTPBehaviorAuthTamper},
		{`{"data":{"role":"reader","role":"viewer"}}`, 0},
		{`{"command":"pwd"}`, HTTPBehaviorCommand},
		{`[{"role":"reader"},{"role":"root"}]`, 0},
		{`{"queue":{"command":"pwd"}`, 0},
		{`{"step":{"command":"sh","arg":"-c pwd"}}`, 0},
		{`{"a":{"admin":false},"a":{"admin":true}}`, HTTPBehaviorAuthTamper},
	} {
		raw := bulkRequest("application/json", tc.body)
		got, err := d.DetectInto(raw, cfg, nil, &ref)
		if err != nil {
			t.Fatal(err)
		}
		traced, fields, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
		if err != nil || !reflect.DeepEqual(got, traced) {
			t.Fatalf("trace changed %s, %v", tc.body, err)
		}
		ev := got.Evidence
		if ev.Kind != tc.kind || ev.Kind != 0 && (!got.Alert || ev.Location != LocBody || uint(ev.Index) >= uint(len(fields))) {
			t.Errorf("body %s evidence %+v alert %v", tc.body, ev, got.Alert)
		}
	}
}

func TestMemberAdmissionBoundary(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Limits.MaxRegions = 1
	for _, body := range []string{
		`{"role":"reader","role":"root"}`,
		`{"long":"skipped","command":"pwd"}`,
	} {
		got, err := d.DetectInto(bulkRequest("application/json", body), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		if got.Evidence.Kind == HTTPBehaviorAuthTamper || got.Evidence.Kind == HTTPBehaviorCommand {
			t.Errorf("attached missing field to %s: %+v", body, got.Evidence)
		}
	}
}
