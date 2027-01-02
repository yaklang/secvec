//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPMarkupRegions(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{codeExample + regionAction, codeExample + "<script>node.innerHTML = location.search</script>"} {
		raw := append(scalarRequests(s)[:4], bulkRequest("text/plain", s))
		for i, b := range raw {
			r, sh, err := d.ShadowInto(b, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorActiveMarkup || sh.WouldBlock() {
				t.Errorf("carrier %d alert %t evidence %+v action %v err %v", i, r.Alert, r.Evidence, sh.Action, err)
			}
		}
	}
	for _, s := range []string{codeExample, codeExample + "<script type='application/json'>{\"v\":2}</script>"} {
		for i, b := range scalarRequests(s)[:4] {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || r.Evidence.Kind == secvec.HTTPBehaviorActiveMarkup {
				t.Errorf("inactive carrier %d evidence %+v err %v", i, r.Evidence, err)
			}
		}
	}
}

func TestHTTPComponentBinding(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{stateComponent, dataView} {
		for i, b := range append(scalarRequests(s)[:4], bulkRequest("text/plain", s)) {
			r, sh, err := d.ShadowInto(b, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorActiveMarkup || sh.WouldBlock() {
				t.Errorf("carrier %d alert %t evidence %+v action %v err %v", i, r.Alert, r.Evidence, sh.Action, err)
			}
		}
	}
}
