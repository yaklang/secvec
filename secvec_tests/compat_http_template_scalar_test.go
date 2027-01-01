//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestTemplateScalarFieldScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"{{2*4}}", "﹛﹛１７＊６﹜﹜", "＃｛5*'2'｝", "%{13*28}", "<%= 12*4 %>", "{{ config.keys() }}", "{{request.environ}}", "<%= process.env %>"} {
		for i, raw := range scalarRequests(s)[:4] {
			r, sh, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorTemplateProbe || sh.WouldBlock() {
				t.Errorf("%q carrier %d alert %t evidence %+v action %v error %v", s, i, r.Alert, r.Evidence, sh.Action, err)
			}
		}
	}
	for _, body := range []string{`{"a":"{{2*","b":"4}}"}`, `{"v":"{{ price * quantity }}"}`, `{"v":"2 * 4"}`} {
		r, err := d.DetectInto(bulkRequest("application/json", body), cfg, nil, w)
		if err != nil || r.Evidence.Kind == secvec.HTTPBehaviorTemplateProbe {
			t.Errorf("field scope %s: %+v %v", body, r.Evidence, err)
		}
	}
}
