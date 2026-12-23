//go:build minirehs_regions

package secvec

import "testing"

func TestHTTPWordAssembly(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"${TERM:18:1}${LANG:23:1}", "G\x60e\x60t-Location", "i^pconfig /all"} {
		for i, raw := range scalarRequests(s)[:4] {
			r, sh, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorCommand || sh.WouldBlock() {
				t.Errorf("%q carrier %d alert %t evidence %+v action %v error %v", s, i, r.Alert, r.Evidence, sh.Action, err)
			}
		}
	}
	for _, body := range []string{`{"a":"${TERM:1:1}","b":"${LANG:2:1}"}`, `{"v":"${YEAR:0:1}${YEAR:1:1}"}`} {
		r, err := d.DetectInto(bulkRequest("application/json", body), cfg, nil, w)
		if err != nil || r.Evidence.Kind == HTTPBehaviorCommand {
			t.Errorf("unbound evidence %s: %+v %v", body, r.Evidence, err)
		}
	}
}
