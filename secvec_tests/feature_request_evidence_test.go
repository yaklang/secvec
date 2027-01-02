//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestHTTPRequestEvidence(t *testing.T) {
	var w sv.FlowWorkspace
	for _, tc := range []struct {
		method, headers, body string
		risk, auth, rpc       float32
	}{
		{"GET", "", "", .15, 0, 0},
		{"POST", "Cookie: theme=summer\r\n", "[\"query\"]", .65, .8, .95},
		{"PATCH", "Authorization: example\r\nCookie: theme=blue\r\n", "{\"query\":\"books\"}", .8, 1, 0},
		{"DELETE", "Cookie: theme=blue\r\nAuthorization: example\r\n", "  [\"query\"] ", .92, 1, .95},
		{"PUT", "", "[]", .8, 0, 0},
		{"MOVE", "", "{\"jsonrpc\":2}", 1, 0, 1}, // The declared parameter adds a full-strength signal.
		{"HEAD", "", "[", .15, 0, 0},
		{"GET", "", "{\"titles\":[\"query\"]}", .15, 0, 0},
		{"OPTIONS", "", "[\"QUERY\"]", .15, 0, .95},
		{"GET", "", "", .15, 0, 0},
	} {
		raw := []byte(tc.method + " /items HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/json\r\n" + tc.headers + "\r\n" + tc.body)
		vec := sv.DissectHTTPInto(raw, nil, &w).Vec2x
		got := [3]float32{vec[sv.Dim2xHTTPMethodRisk], vec[sv.Dim2xHTTPHasAuth], vec[sv.Dim2xHTTPIsWebhookRPC]}
		if got != [3]float32{tc.risk, tc.auth, tc.rpc} {
			t.Fatalf("%s size %d got method/auth/rpc %v", tc.method, len(tc.body), got)
		}
	}
}
