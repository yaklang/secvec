//go:build minirehs_regions

package secvec

import "testing"

func TestHTTPHeaderBoundaryInOneField(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, sep := range []string{"\r\n", "\u0085", "\u2028", "\u2029"} {
		for i, raw := range scalarRequests("green" + sep + "X-Sample-Label: tea")[:4] {
			r, sh, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || !r.Alert || r.Evidence.Kind.family() != ClassCRLF || r.Evidence.Kind != HTTPBehaviorHeaderBoundary || sh.WouldBlock() {
				t.Errorf("%q carrier %d alert %t family %s evidence %+v action %v error %v", sep, i, r.Alert, r.Evidence.Kind.family(), r.Evidence, sh.Action, err)
			}
		}
	}
	for _, body := range []string{`{"a":"green\u2028","b":"X-Field: tea"}`, `{"v":"label: green\nX-Field: tea"}`, `{"v":"one\u2029Topic: two"}`} {
		r, err := d.DetectInto(bulkRequest("application/json", body), cfg, nil, w)
		if err != nil || r.Evidence.Kind == HTTPBehaviorHeaderBoundary {
			t.Errorf("unbound evidence %s: %+v %v", body, r.Evidence, err)
		}
	}
}
