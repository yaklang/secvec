//go:build minirehs_regions

package secvec

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"
)

func TestMorphemeInterpolationFieldEvidence(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	for _, expr := range []string{foldedExpression, "｛｛ 𝐜𝐨𝐥𝐨𝐫() ｝｝", "{{ 𝐜𝐨𝐥𝐨𝐫.get() }}"} {
		for _, mode := range []string{"query", "form", "json", "http"} {
			raw, span := islandRequest(t, mode, expr)
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(prior, sh) {
				t.Fatalf("candidate parity for %s", mode)
			}
			if len(r.Candidates) != 1 || r.Candidates[0].Source != "morpheme.interpolation" || r.Candidates[0].Family != ClassSSTI {
				t.Errorf("%s missing interpolation evidence: %+v", mode, r.Candidates)
			}
			i := bytes.Index(raw, span)
			if !r.Alert || r.Review || !r.Coverage.Complete || sh.WouldBlock() ||
				r.Family != ClassSSTI || !r.Evidence.Localized || i < 0 || r.Evidence.Start != i || r.Evidence.End != i+len(span) ||
				!r.Evidence.Decoded || r.Attribution == string(HTTPAlertMorpheme) && (r.Uncertainty&RequiresFieldContext == 0 ||
				r.ShouldBlock(DetectionPolicy{Source: HTTPRequestRisk, AlertAt: .01, BlockAt: .02})) {
				t.Errorf("%s %q alert=%t review=%t family=%q source=%s evidence=%+v context=%d blocked=%t", mode, expr, r.Alert, r.Review, r.Family, r.Attribution, r.Evidence, r.Uncertainty, sh.WouldBlock())
			}
		}
	}
	twice, _ := islandRequest(t, "query", url.QueryEscape(foldedExpression))
	for _, raw := range [][]byte{
		twice,
		bulkRequest("application/json", `{"left":"＄｛｛８","right":"＋３｝｝"}`),
		bulkRequest("application/json", `{"info":"template ＄｛｛８＋３｝｝"}`),
		bulkRequest("text/plain", foldedExpression),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nUser-Agent: " + foldedExpression + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nReferer: " + foldedExpression + "\r\n\r\n"),
	} {
		r, _, _, err := e.TraceHTTPInto(raw, w)
		if err != nil || r.Family == ClassSSTI {
			t.Errorf("unexpected field interpolation %v %+v", err, r)
		}
	}
}
