//go:build minirehs_regions

package secvec

import (
	"bytes"
	"reflect"
	"testing"
)

func TestMorphemeCountedFields(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	for _, mode := range []string{"query", "form", "json", "http"} {
		for _, v := range []string{countedAction, countedDisplay, countedOption} {
			raw, span := islandRequest(t, mode, v)
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, old, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(sh, old) || sh.WouldBlock() || r.Review || !r.Coverage.Complete || r.Alert != (v == countedAction) {
				t.Errorf("%s active=%v alert=%v review=%v complete=%v shadow=%v family=%s %v", mode, v == countedAction, r.Alert, r.Review, r.Coverage.Complete, sh.WouldBlock(), r.Family, err)
			}
			if !r.Alert {
				continue
			}
			a := bytes.Index(raw, span)
			if r.Family != ClassDeserialization || r.Uncertainty&RequiresFieldContext == 0 || r.Attribution != string(HTTPAlertMorpheme) ||
				!r.Evidence.Localized || !r.Evidence.Decoded || a < 0 || r.Evidence.Start != a || r.Evidence.End != a+len(span) ||
				r.ShouldBlock(DetectionPolicy{Source: HTTPRequestRisk, AlertAt: .01, BlockAt: .02}) {
				t.Errorf("%s attribution %+v", mode, r.DetectionResult)
			}
		}
	}
}

func TestMorphemeCountedIsolation(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	for _, raw := range [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + countedAction + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nReferer: " + countedAction + "\r\n\r\n"),
		bulkRequest("text/plain", countedAction),
		bulkRequest("application/json", "{\"a\":\"a:1:{s:7:\\\"command\\\";\",\"b\":\"s:8:\\\"hostname\\\";}\"}"),
	} {
		_, _, r, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution == string(HTTPAlertMorpheme) && r.Family == ClassDeserialization {
			t.Errorf("cross-field attribution %+v %v", r, err)
		}
	}
}

func TestCountedReviewOwnership(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = []httpFieldMeta{{component: httpValueOnly, benignSerialized: true}, {component: httpValueOnly, benignSerialized: true}}
	m := &w.views.fields[0]
	m.keepIsland(islandDecision{family: ClassDeserialization, contextual: true, structural: true, end: 41})
	m.island.explanation = true
	var r HTTPDetection
	r.Review, r.BaseAlert = true, true
	r.Regions.Fields = []HTTPRegion{{Index: 0, Location: LocQuery}}
	v := &r.Regions.Fields[0]
	v.Vector[DimHTTPParamComplete] = 1
	w.confirmReviewedField(&r, 0)
	v.Index = 1
	w.confirmFieldEvidence(&r, 0, true)
	v.Index = 0
	v.Vector[DimHTTPParamRepeated] = 1
	w.confirmFieldEvidence(&r, 0, true)
	v.Vector[DimHTTPParamRepeated] = 0
	r.Incomplete = true
	w.confirmFieldEvidence(&r, 0, true)
	if !r.Review || r.Alert || !m.island.explanation {
		t.Fatal("unrelated or incomplete review was overridden")
	}
	r.Incomplete = false
	w.confirmFieldEvidence(&r, 0, true)
	if !r.Alert || r.Review || r.Outcome != HTTPReviewAlerted || m.island.explanation {
		t.Fatal("lost complete serialized field")
	}
}
