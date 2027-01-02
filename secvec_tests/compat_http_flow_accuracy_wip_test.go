//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestHTTPProtocolCacheEarlyOrigin(t *testing.T) {
	const host = "oast.example"
	raw := []byte("GET /api HTTP/1.1\r\nOrigin: https://" + host + "\r\nOrigin: https://" + host + "\r\n\r\n")
	var ws secvec.FlowWorkspace
	for range 2 {
		fd := secvec.DissectHTTPInto(raw, nil, &ws)
		st := ws.ScanStats()
		if len(fd.Params) != 2 || st.ProtocolCalls != 2 || st.ProtocolRegions != 3 || st.ProtocolBytes != 4+2*len(host) {
			t.Fatalf("duplicate origin: %d fields, stats %+v", len(fd.Params), st)
		}
	}
}
