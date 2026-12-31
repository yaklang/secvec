//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"strings"
	"testing"
)

func TestBrowserOriginMessage(t *testing.T) {
	plan, err := browserPlan()
	if err != nil {
		t.Fatal(err)
	}
	var fs ragel.FlowCursor
	diagnostic := func(t *testing.T, s string) bool {
		t.Helper()
		input := businessRequest("{\"message\":\"" + s + "\"}")
		r := contractBrowser{part: plans.FlowJSONString}
		if err := fs.Reset(plan, plans.FlowRequest, 0, &r); err != nil {
			t.Fatal(err)
		}
		if n, err := fs.Feed(input, true); err != nil || n != len(input) || !fs.Done() || r.count != 1 || r.facts.end-r.facts.start != len(s) {
			t.Fatalf("message count=%d width=%d/%d: %v", r.count, n, len(input), err)
		}
		ok, known := r.facts.originDiagnostic()
		if !known {
			t.Fatalf("missing origin facts on %d bytes", len(s))
		}
		return ok
	}
	const a = "https://docs.example.test"
	const b = "https://cdn.example.test"
	const text = `Blocked a frame with origin \"https://docs.example.test\" from accessing a frame with origin \"https://cdn.example.test\". Protocols, domains, and ports must match.`
	t.Run("diagnostic", func(t *testing.T) {
		for _, s := range []string{text, strings.TrimSuffix(text, "."), "SecurityError (DOM Exception 18): " + text} {
			if !diagnostic(t, s) {
				t.Errorf("unrecognized error %q", s)
			}
		}
		for _, s := range []string{"see " + text, text + " extra", text[:len(text)-2], strings.Replace(text, a, b, 1)} {
			if diagnostic(t, s) {
				t.Errorf("not a complete diagnostic %q", s)
			}
		}
		for _, v := range []string{a + "/page", a + "?q=1", a + "#note", "http://user@docs.example.test", "http://127.0.0.1", "ftp://docs.example.test", "https://test..invalid", "https://docs%2Eexample.test"} {
			if diagnostic(t, strings.Replace(text, a, v, 1)) {
				t.Errorf("unexpected origin %q", v)
			}
		}
	})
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
