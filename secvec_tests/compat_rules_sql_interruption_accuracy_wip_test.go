//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

// A quote edge carries no DML operation. Its role must remain observable
// by the detector without inventing a SELECT/FROM signal for model users.
func TestInterruptedClauseProjection(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"481'--", "27' DESC --"} {
		v := secvec.EmbedPayload2x([]byte(s))
		if v[secvec.DimPrimSQLDML] >= .9 {
			t.Errorf("spurious projection on %q: %f", s, v[secvec.DimPrimSQLDML])
		}
		r, err := m.DetectPayload([]byte(s))
		if err != nil || !r.Alert || r.Family != secvec.ClassSQLi {
			t.Errorf("missing quote boundary %q: alert=%v family=%s err=%v", s, r.Alert, r.Family, err)
		}
	}
}
