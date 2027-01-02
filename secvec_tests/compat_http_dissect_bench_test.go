//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

// Region-only requests return before the response branch. A response-only
// dissection exercises the status, headers and the legacy sketch directly.
func BenchmarkDissectHTTPResponse(b *testing.B) {
	const cache = "Date: Sat, 17 Jan 2026 14:10:05 GMT\r\nServer: Example\r\nCache-Control: public, max-age=1800\r\nVary: Accept-Encoding\r\nETag: \"b5c123\"\r\nConnection: keep-alive\r\n"
	const media = "Content-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\n"
	cases := []struct{ name, raw string }{
		{"Status", "HTTP/1.1 204 No Content\r\n\r\n"},
		{"Common", "HTTP/1.1 200 OK\r\n" + cache + media + "\r\n"},
		{"Redirect", "HTTP/1.1 302 Found\r\n" + cache + "Location: https://shop.example.org/shop/items/list/5849\r\n" + media + "\r\n"},
		{"Download", "HTTP/1.1 200 OK\r\n" + cache + "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"catalog.csv\"\r\nContent-Length: 0\r\n\r\n"},
		{"Unknown", "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Note: blue\r\n", 16) + "\r\n"},
		{"Body", "HTTP/1.1 200 OK\r\n" + cache + "Content-Type: application/json\r\nContent-Length: 16\r\n\r\n{\"color\":\"teal\"}"},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			var ws secvec.FlowWorkspace
			resp := []byte(tc.raw)
			secvec.DissectHTTPInto(nil, resp, &ws)
			b.ReportAllocs()
			b.SetBytes(int64(len(resp)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				secvec.DissectHTTPInto(nil, resp, &ws)
			}
		})
	}
}
