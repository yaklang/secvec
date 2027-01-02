//go:build !minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestIslandDiagRequiresHTTPForWireFraming(t *testing.T) {
	opt := secvec.HTTPFramingOptions{WireMessage: true}
	if _, err := secvec.DiagnoseHTTPIslandsWithFraming(nil, "", opt); err == nil {
		t.Error("explicit wire framing silently downgraded to payload")
	}
	if _, err := secvec.ProfileHTTPIslandCorpusWithFraming(nil, "", false, false, opt); err == nil {
		t.Error("batch profiling requires HTTP")
	}
}
