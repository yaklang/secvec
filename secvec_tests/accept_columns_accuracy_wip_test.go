//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestAcceptFlowReuse(t *testing.T) {
	var w secvec.FlowWorkspace
	for i, tc := range acceptFixtureRows() {
		req := []byte("GET /items HTTP/1.1\r\nHost: example.invalid\r\n" + tc.lines + "\r\n\r\n")
		owned := secvec.DissectHTTP(req, nil, secvec.FlowMeta{})
		for _, r := range []*secvec.FlowDissection{&owned, secvec.DissectHTTPInto(req, nil, &w)} {
			seen := 0
			for _, f := range r.Params {
				if f.Location == secvec.LocHeader && f.Name == "accept" {
					seen++
					if f.Value != tc.want {
						t.Fatalf("case %d: wrong value length %d", i, len(f.Value))
					}
				}
			}
			if seen > 1 || (seen == 0) != (tc.want == "") {
				t.Fatal(i, seen)
			}
		}
	}
}
