//go:build secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPayloadAttributeEvidence(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const lead = `style=width:expression(confirm(`
	for _, v := range []string{lead, url.QueryEscape(lead)} {
		for _, prefix := range []string{"", strings.Repeat("Ordinary paragraph with a short sentence.\n\n", 512)} {
			raw := []byte(prefix + v + "2))")
			r, err := m.DetectPayload(raw)
			if err != nil || r.Incomplete || !r.Alert || r.Review || r.Family != secvec.ClassXSS || r.Source != secvec.PayloadFromBehavior ||
				!r.Evidence.Localized || r.Evidence.DominantChain != "active_attribute" ||
				r.Evidence.ByteStart != len(prefix) || r.Evidence.ByteEnd != len(prefix)+len(v) || r.Evidence.Decoded != (v != lead) || r.ScannedBytes != len(raw) {
				t.Errorf("attribute at %d encoded %t, alert %t family %s source %s evidence %+v err %v", len(prefix), v != lead, r.Alert, r.Family, r.Source, r.Evidence, err)
			}
		}
	}
}
