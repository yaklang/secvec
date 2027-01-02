//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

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
