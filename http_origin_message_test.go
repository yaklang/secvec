//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"
)

func TestBrowserOriginMessage(t *testing.T) {
	const a = "https://docs.example.test"
	const b = "https://cdn.example.test"
	const text = `Blocked a frame with origin \"https://docs.example.test\" from accessing a frame with origin \"https://cdn.example.test\". Protocols, domains, and ports must match.`
	for _, s := range []string{text, strings.TrimSuffix(text, "."), "SecurityError (DOM Exception 18): " + text} {
		if !browserOriginMessage(s) {
			t.Errorf("unrecognized error %q", s)
		}
	}
	for _, s := range []string{"see " + text, text + " extra", text[:len(text)-2], strings.Replace(text, a, b, 1)} {
		if browserOriginMessage(s) {
			t.Errorf("not a complete diagnostic %q", s)
		}
	}
	for _, v := range []string{a + "/page", a + "?q=1", a + "#note", "http://user@docs.example.test", "http://127.0.0.1", "ftp://docs.example.test", "https://test..invalid", "https://docs%2Eexample.test"} {
		if browserOriginMessage(strings.Replace(text, a, v, 1)) {
			t.Errorf("unexpected origin %q", v)
		}
	}
	d, cfg := businessWorker(t)
	cfg.DisableSparseActive = true
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, tc := range []struct {
		name, s string
		plain   bool
	}{
		{"message", text, true}, {"errorMessages", text, true}, {"redirect_url", text, false},
		{"message", strings.Replace(text, a, a+"/page", 1), false},
	} {
		r, err := d.DetectInto(businessRequest(`{"`+tc.name+`":"`+tc.s+`"}`), cfg, nil, &w)
		if err != nil || r.Incomplete || len(r.Regions.Fields) == 0 {
			t.Fatal("missing diagnostic field", err)
		}
		v := r.Regions.Fields[0].Vector
		if (v[Dim2xSubOpenRedirect] == 0) != tc.plain || tc.plain && (r.Alert || r.Review) {
			t.Errorf("%s plain=%v redirect=%.2f alert=%v review=%v", tc.name, tc.plain, v[Dim2xSubOpenRedirect], r.Alert, r.Review)
		}
	}
	for _, s := range []string{`"messages":["` + text + `"],"item":"42 AND 7=7"`, `"item":"42 AND 7=7","message":"` + text + `"`} {
		r, err := d.DetectInto(businessRequest("{"+s+"}"), cfg, nil, &w)
		if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorSQL {
			t.Errorf("other field lost, evidence=%+v err=%v", r.Evidence, err)
		}
	}
}
