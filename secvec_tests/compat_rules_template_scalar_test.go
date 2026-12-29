package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestNamedTemplateRenderIsNotAnInvocationProof(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{
		"{{template \"layout/title\" .}}",
		"{{template \"shared/address-card\" dict \"Customer\" .}}",
		"{{ template \"reports/table/cell\" . }}",
	} {
		if out, err := m.DetectPayload([]byte(action)); err != nil || out.Alert {
			t.Errorf("named render %q: alert=%v family=%s source=%v err=%v", action, out.Alert, out.Family, out.Source, err)
		}
	}
}
