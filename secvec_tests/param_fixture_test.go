package secvec_tests

import (
	"os"
	"testing"

	"github.com/yaklang/secvec"
)

// Read the source of the embedded model into private test memory. Validate
// the intact model before testing rejection of damaged or mismatched inputs.
func httpParamAsset(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../assets/http_param.svhp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secvec.DecodeHTTPParamModel(data); err != nil {
		t.Fatal(err)
	}
	return data
}
