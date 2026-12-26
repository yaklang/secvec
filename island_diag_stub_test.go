//go:build !minirehs_regions

package secvec

import "testing"

func TestIslandDiagRequiresHTTPForWireFraming(t *testing.T) {
	opt := HTTPFramingOptions{WireMessage: true}
	if _, err := DiagnoseHTTPIslandsWithFraming(nil, "", opt); err == nil {
		t.Error("explicit wire framing silently downgraded to payload")
	}
	if _, err := ProfileHTTPIslandCorpusWithFraming(nil, "", false, false, opt); err == nil {
		t.Error("batch profiling requires HTTP")
	}
}
