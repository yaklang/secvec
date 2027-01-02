//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestOperandDetection(t *testing.T) {
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"shelf%7Chead%7Csection", "books|cat|stories", "Garden Design & More | Favorites", `{"heading":"Restaurants, Parks, Books & More"}`} {
			b := []byte(raw)
			result, err := m.DetectPayload(b)
			if err != nil || result.Incomplete || result.Alert || result.Review || result.Risk != 0 || result.Family != "" || result.ScannedBytes != len(b) {
				t.Errorf("%q alert=%v review=%v family=%v err=%v", raw, result.Alert, result.Review, result.Family, err)
			}
			if result.Prediction.IsAttack && !result.Prediction.AllowlistVetoed && result.Source != secvec.PayloadFromContext {
				t.Errorf("%q missing context attribution", raw)
			}
		}
	}
}
