//go:build minirehs_regions

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

func TestCommittedCredentialSpelling(t *testing.T) {
	var ws sv.FlowWorkspace
	for i, tc := range []struct{ k, x, want string }{
		{"Authorization", "Basic    alpha", "alpha"},
		{"authorization", "BeArEr\t\tbeta", "beta"},
		{"Authorization", "Bearerx text", "Bearerx text"},
		{"Authorization", "Basic  \t", "Basic"},
		{"Authorization", "bas \t sample", "bas \t sample"},
		{"Authorization", "bear", "bear"},
		{"Authorization", "BASIC value%2By", "value%2By"},
		{"X-Custom", "Basic  alpha", "Basic  alpha"},
		{"Authorization", "Basic  " + strings.Repeat("a", 3200), strings.Repeat("a", 3200)},
		{"Authorization", "Bearer  " + strings.Repeat("xyz", 1550), strings.Repeat("xyz", 1550)},
	} {
		input := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n" + tc.k + ": " + tc.x + "\r\n\r\n")
		fd, rows := sv.DissectHTTPParamsInto(input, nil, &ws)
		clear(input)
		if len(fd.Params) != 1 || len(rows) != 1 || fd.Params[0].Value != tc.want || fd.Host != "example.test" {
			t.Fatalf("case %d ownership fields=%d", i, len(fd.Params))
		}
		ref := sv.EmbedPayload2xString(tc.want)
		for j, v := range ref[:sv.Dim2xHasHTTPCtx] {
			if math.Float32bits(rows[0][j]) != math.Float32bits(v) {
				t.Fatalf("case %d coordinate %d", i, j)
			}
		}
	}
}
