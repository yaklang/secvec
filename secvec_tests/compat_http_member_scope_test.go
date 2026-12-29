//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMemberObservationTraceParity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	for _, tc := range []struct {
		body string
		kind secvec.HTTPBehavior
	}{
		{`{"data":{"role":"reader","role":"root"}}`, secvec.HTTPBehaviorAuthTamper},
		{`{"data":{"role":"reader","role":"viewer"}}`, 0},
		{`{"command":"pwd"}`, secvec.HTTPBehaviorCommand},
		{`[{"role":"reader"},{"role":"root"}]`, 0},
		{`{"queue":{"command":"pwd"}`, 0},
		{`{"step":{"command":"sh","arg":"-c pwd"}}`, 0},
		{`{"a":{"admin":false},"a":{"admin":true}}`, secvec.HTTPBehaviorAuthTamper},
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
		if ev.Kind != tc.kind || ev.Kind != 0 && (!got.Alert || ev.Location != secvec.LocBody || uint(ev.Index) >= uint(len(fields))) {
			t.Errorf("body %s evidence %+v alert %v", tc.body, ev, got.Alert)
		}
	}
}

func TestMemberAdmissionBoundary(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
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
		if got.Evidence.Kind == secvec.HTTPBehaviorAuthTamper || got.Evidence.Kind == secvec.HTTPBehaviorCommand {
			t.Errorf("attached missing field to %s: %+v", body, got.Evidence)
		}
	}
}

func TestMemberRecordMultipart(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	value := []byte(`{"role":"reader","role":"root"}`)
	part := func(k string, body []byte) []byte { return formPart(k, "", body) }
	for _, tc := range []struct {
		body []byte
		want bool
	}{
		{formBody(part("options", value)), true},
		{formBody(formPart("options", "\r\nContent-Type: application/json", value)), true},
		{formBody(formPart("data", "; filename=\"demo.json\"", value)), false},
		{formBody(part("options", []byte(`{"role":"reader"}`)), part("options", []byte(`{"role":"root"}`))), false},
		{formBody(part("options", append(append([]byte{}, value...), '\n', '{', '}'))), false},
	} {
		got, err := d.DetectInto(bulkRequest("multipart/form-data; boundary=ExampleX", string(tc.body)), cfg, nil, w)
		if err != nil || (got.Evidence.Kind == secvec.HTTPBehaviorAuthTamper) != tc.want {
			t.Errorf("multipart owner wanted %t, got %+v, err %v", tc.want, got.Evidence, err)
		}
	}
}
