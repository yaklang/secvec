//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeSingleRecordResolution(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"\ufeffitem,qty\npaper,12", "\"state\",\"count\"\r\n\"CA\",\"27\"", "\ufeff\"state\",\"count\"\r\n\"CA\",\"27\"", "size;volume\n8;10\n9;16", "\ufeff[3, 5, 8]"} {
		r, err := m.DetectPayloadResult([]byte(s), secvec.PayloadResultOptions{})
		if err != nil || r.Alert || r.Review || !r.Coverage.Complete || r.Family != "" {
			t.Errorf("closed data %q: %v, %+v", s, err, r)
		}
	}
	for _, s := range []string{"name,qty\nsum,=B1", "\ufefftitle,price\nid,90\nn,onload()"} {
		r, err := m.DetectPayloadResult([]byte(s), secvec.PayloadResultOptions{})
		if err != nil || !r.Alert {
			t.Errorf("changed non-scalar or incomplete record %q: %v, %+v", s, err, r)
		}
	}
}
