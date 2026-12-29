//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeCountedFields(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	for _, mode := range []string{"query", "form", "json", "http"} {
		for _, v := range []string{countedAction, countedDisplay, countedOption} {
			raw, span := islandRequest(t, mode, v)
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, old, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(sh, old) || sh.WouldBlock() || r.Review || !r.Coverage.Complete || r.Alert != (v == countedAction) {
				t.Errorf("%s active=%v alert=%v review=%v complete=%v shadow=%v family=%s %v", mode, v == countedAction, r.Alert, r.Review, r.Coverage.Complete, sh.WouldBlock(), r.Family, err)
			}
			if !r.Alert {
				continue
			}
			a := bytes.Index(raw, span)
			if r.Family != secvec.ClassDeserialization || r.Uncertainty&secvec.RequiresFieldContext == 0 || r.Attribution != string(secvec.HTTPAlertMorpheme) ||
				!r.Evidence.Localized || !r.Evidence.Decoded || a < 0 || r.Evidence.Start != a || r.Evidence.End != a+len(span) ||
				r.ShouldBlock(secvec.DetectionPolicy{Source: secvec.HTTPRequestRisk, AlertAt: .01, BlockAt: .02}) {
				t.Errorf("%s attribution %+v", mode, r.DetectionResult)
			}
		}
	}
}

func TestMorphemeCountedIsolation(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	for _, raw := range [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + countedAction + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nReferer: " + countedAction + "\r\n\r\n"),
		bulkRequest("text/plain", countedAction),
		bulkRequest("application/json", "{\"a\":\"a:1:{s:7:\\\"command\\\";\",\"b\":\"s:8:\\\"hostname\\\";}\"}"),
	} {
		_, _, r, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || r.Attribution == string(secvec.HTTPAlertMorpheme) && r.Family == secvec.ClassDeserialization {
			t.Errorf("cross-field attribution %+v %v", r, err)
		}
	}
}
