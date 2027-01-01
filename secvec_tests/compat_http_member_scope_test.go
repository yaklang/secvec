//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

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
