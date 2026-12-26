//go:build minirehs_regions

package secvec

import (
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// Exercise the complete request dissection used by screening, in isolation
// from model inference. Workspaces and input stay hot, as in DetectInto.
func BenchmarkDissectHTTPWire(b *testing.B) {
	const host = "Host: shop.example.org\r\n"
	const client = "User-Agent: ExampleClient/2.5 (Mobile)\r\nAccept: application/json\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: keep-alive\r\n"
	const browser = "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\n" +
		"Accept-Encoding: gzip, deflate, br\r\nAccept-Language: en-US,en;q=0.9\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n" +
		"Sec-Fetch-Mode: navigate\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-User: ?1\r\nSec-Fetch-Dest: document\r\n" +
		"Sec-CH-UA: \"Browser\";v=\"17\"\r\nSec-CH-UA-Mobile: ?0\r\nSec-CH-UA-Platform: \"macOS\"\r\n" +
		"Connection: keep-alive\r\nReferer: https://shop.example.org/index.html\r\nUpgrade-Insecure-Requests: 1\r\n"
	post := func(media, data string) string {
		return "POST /api/v1/items HTTP/1.1\r\n" + host + client + "Content-Type: " + media + "\r\nContent-Length: " + strconv.Itoa(len(data)) + "\r\n\r\n" + data
	}
	type fixture struct{ name, req string }
	rows := []fixture{
		{"Minimal", "GET / HTTP/1.1\r\n" + host + "\r\n"},
		{"API", "GET /v2/products/12974?page=2&limit=30&order=asc&category=clothing HTTP/1.1\r\n" + host + client + "X-Trace-Id: a73f4b8d25\r\n\r\n"},
		{"Browser", "GET /store/cart HTTP/1.1\r\n" + host + browser + "\r\n"},
		{"Cookies", "GET /products/new?filter=light+blue HTTP/1.1\r\n" + host + browser + "Cookie: lang=en; region=west; theme=dark; token=76b77f2de8a3460aa0b54c; count=12\r\n\r\n"},
		{"JSON", post("application/json", `{"name":"blue shirt","qty":1,"color":"blue","enabled":true}`)},
		{"Form", post("application/x-www-form-urlencoded", "name=blue+shirt&qty=1&color=blue&section=front&page=4")},
		{"LongQuery", "GET /v1/list?title=" + strings.Repeat("spring-collection-", 56) + "&lang=en&count=30&offset=3 HTTP/1.1\r\n" + host + client + "\r\n"},
		{"ManyHeaders", "GET /overview HTTP/1.1\r\n" + host + client + strings.Repeat("X-Item-Name: blue\r\n", 24) + "\r\n"},
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	// Keep diagnostic extremes out of the equal-weight mix.
	extra := []fixture{
		{"LongPath", "GET /" + strings.Repeat("store/blue-shirts/seasonal/", 24) + "catalog.json HTTP/1.1\r\n" + host + client + "\r\n"},
		{"Static", "GET /products/catalog/current/images/thumbnail.png HTTP/1.1\r\n" + host + client + "\r\n"},
		{"Plain", "GET /search?q=book HTTP/1.1\r\n" + host + client + "\r\n"},
		{"Encoded", "GET /search?q=" + strings.Repeat("caf%C3%A9%20", 50) + " HTTP/1.1\r\n" + host + client + "\r\n"},
		{"Negotiation", "GET / HTTP/1.1\r\n" + host + "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\n\r\n"},
		{"ManyPairs", "GET /list?a=apples&b=blue&c=7&d=8&e=9&f=y&g=1&h=cherry&i=o&j=p&k=1&l=11&m=19 HTTP/1.1\r\n" + host + client + "\r\n"},
		{"Forward", "GET https://shop.example.org/app/store/items/42 HTTP/1.1\r\n" + host + client + "\r\n"},
		{"EntityJSON", post("application/json; charset=utf-8", "{\"item\":\"lamp\",\"qty\":1}")},
		{"EntityPlain", post("text/plain; charset=UTF-8", "A plain text message for the customer.")},
		{"EntityMixed", post("multipart/mixed; boundary=sample", "--sample\r\nContent-Type: text/plain\r\n\r\nblue\r\n--sample--\r\n")},
		{"EntityChunked", "POST /messages HTTP/1.1\r\n" + host + "Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nblue\r\n0\r\n\r\n"},
		{"Mix", ""},
	}
	for _, row := range append(rows, extra...) {
		b.Run(row.name, func(b *testing.B) {
			var w HTTPRegionWorkspace
			defer w.Close()
			batch := &w.frame.batch
			batch.regions, batch.views = &w.budget, &w.views
			var inputs [][]byte
			n := 0
			runRows := []fixture{row}
			if row.req == "" {
				runRows = rows
			}
			for _, item := range runRows {
				inputs = append(inputs, []byte(item.req))
				n += len(item.req)
			}
			run := func(raw []byte) {
				batch.slots = batch.slots[:0]
				batch.identifiers = batch.identifiers[:0]
				w.views.fields = w.views.fields[:0]
				w.budget = httpRegionBudget{jsonBoundariesOnly: true, screen: true, maxFields: cfg.Limits.MaxRegions, maxBytes: cfg.Limits.MaxBytes, decodeBytes: cfg.MaxDecodeBytes}
				w.budget.fold.enabled = true
				var fd FlowDissection
				dissectHTTP(raw, nil, FlowMeta{}, unsafe.String(unsafe.SliceData(raw), len(raw)), &fd, &w.frame, nil, true)
			}
			for _, raw := range inputs {
				run(raw)
			}
			b.SetBytes(int64(n / len(inputs)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				run(inputs[i%len(inputs)])
			}
			b.StopTimer()
		})
	}
}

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
			var ws FlowWorkspace
			resp := []byte(tc.raw)
			DissectHTTPInto(nil, resp, &ws)
			b.ReportAllocs()
			b.SetBytes(int64(len(resp)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				DissectHTTPInto(nil, resp, &ws)
			}
		})
	}
}
