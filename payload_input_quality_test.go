package secvec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestCleanIdentifiersHaveNoURLOrAuthEvidence(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4096; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("warehouse-shipment-%d", i)))
		digest := hex.EncodeToString(sum[:])
		sum[6], sum[8] = sum[6]&15|64, sum[8]&63|128
		u := hex.EncodeToString(sum[:16])
		uuid := u[:8] + "-" + u[8:12] + "-" + u[12:16] + "-" + u[16:20] + "-" + u[20:]
		for _, raw := range []string{digest, uuid} {
			v := EmbedPayload2xString(raw)
			for dim := Dim2xSubOpenRedirect; dim <= Dim2xSubURLAuthorityRisk; dim++ {
				if v[dim] != 0 {
					t.Fatalf("identifier %d has nonzero white-box dimension %d: %g", i, dim, v[dim])
				}
			}
			if model.PredictFast2x(v).IsAttack {
				t.Fatalf("alert on clean identifier %d", i)
			}
		}
	}
}

func TestIPv6AuthorityUsesAddressScope(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		for _, host := range []string{fmt.Sprintf("::ffff:192.0.2.%d", i), fmt.Sprintf("2001:db8:7f00:%x::2", i)} {
			v := EmbedPayload2xString("https://[" + host + "]/reports/today")
			if v[Dim2xSubURLAuthorityRisk] != 0 || model.PredictFast2x(v).IsAttack {
				t.Fatalf("unexpected authority evidence on documentation address %s", host)
			}
		}
	}
	for _, host := range []string{"::", "::1", "fd00::1", "fe90::10", "::ffff:c0a8:0101", "::ffff:100.64.0.1"} {
		v := EmbedPayload2xString("https://[" + host + "]/reports/today")
		if v[Dim2xSubURLAuthorityRisk] == 0 {
			t.Errorf("missing internal scope for %s", host)
		}
	}
}
