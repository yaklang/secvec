//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

func TestH1CompileParityHTTPChunkingAndReuse(t *testing.T) {
	longClean := strings.Repeat("alpha_beta-0123456789 ", 65) // 1430 B (<= 1536)
	overLimit := strings.Repeat("alpha_beta-0123456789 ", 95) // 2090 B (> 1536, multi-partition)
	longJSON := `{"items":[` + strings.Repeat(`{"id":1,"name":"alice","ok":true},`, 60) + `{"id":99,"name":"bob","ok":false}]}`
	formBody := "a=1&b=2&note=" + strings.ReplaceAll(longClean[:900], " ", "+")
	atkBody := `["com.sun.rowset.JdbcRowSetImpl",{}]`
	mimeBody := "--boundary_123456789012345678901234567890\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nhello\r\n"

	post := func(path, ctype, body string) string {
		return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
			path, ctype, len(body), body)
	}

	requests := []struct {
		name string
		raw  string
	}{
		{
			name: "encoded_cookies_headers_query",
			raw: "GET /static/js/chunk.1a2b.js?flag=true&num=-3.14&kv=foo_1.bar&q=hello+world&enc=a%3D1%26b%3D2&uuid=550e8400-e29b-41d4-a716-446655440000 HTTP/1.1\r\n" +
				"Host: app.example.com\r\n" +
				"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36\r\n" +
				"Sec-CH-UA: \"Chromium\";v=\"124\", \"Google Chrome\";v=\"124\"\r\n" +
				"Referer: https://example.com/dashboard/items\r\n" +
				"X-Email: user.name+tag@sub.example.com\r\n" +
				"X-Time: 2026-12-31T10:50:08Z\r\n" +
				"X-Hex: deadbeef0123456789abcdef01234567\r\n" +
				"X-Apos: it's a fine day today\r\n" +
				"X-UTF8: \xe4\xb8\xad\xe6\x96\x87\xe6\xb5\x8b\xe8\xaf\x95\xe6\x96\x87\xe6\x9c\xac\xe5\x86\x85\xe5\xae\xb9\r\n" +
				"Cookie: sess=%7B%22uid%22%3A123%2C%22role%22%3A%22member%22%7D; bare; k1=hello%20world; bad=%ZZ; dbl=%253cscript; k1=repeat_val; long=" + strings.Repeat("abc123_", 40) + "\r\n" +
				"\r\n",
		},
		{name: "multi_partition_json_body", raw: post("/api/v1.2/items", "application/json", longJSON)},
		{name: "form_body", raw: post("/submit", "application/x-www-form-urlencoded", formBody)},
		{name: "plain_body_under_limit", raw: post("/telemetry", "text/plain", longClean)},
		{name: "plain_body_over_limit", raw: post("/telemetry2", "text/plain", overLimit)},
		{
			name: "attacks_and_language_views",
			raw: fmt.Sprintf("POST /items/../etc/passwd?sqli=1'+OR+'1'%%3D'1&xss=%%3Cscript%%3Ealert(1)%%3C/script%%3E&jwt=eyJhbGciOiJub25lIn0.eyJ1IjoxfQ.&tmpl={{7*7}}&ssrf=http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n"+
				"Host: api.example.com\r\n"+
				"User-Agent: ${jndi:ldap://127.0.0.1/a}\r\n"+
				"Content-Type: application/json\r\n"+
				"Content-Length: %d\r\n\r\n%s", len(atkBody), atkBody),
		},
		{name: "multipart_mime", raw: post("/upload", "multipart/form-data; boundary=boundary_123456789012345678901234567890", mimeBody)},
	}

	var reused sv.FieldSession
	collect := func(s *sv.FieldSession, name string, raw []byte, observeActions bool, chunkMode int) []sv.FieldResult {
		var out []sv.FieldResult
		if err := s.ResetHTTP(plans.FlowRequest, 0, func(r sv.FieldResult) {
			out = append(out, r)
		}); err != nil {
			t.Fatal(name, err)
		}
		if observeActions {
			if err := s.ObserveActions(func(sv.FieldActionFacts) {}); err != nil {
				t.Fatal(name, err)
			}
		}
		buf := append([]byte(nil), raw...)
		rng := rand.New(rand.NewSource(19))
		for pos := 0; pos < len(buf); {
			step := len(buf)
			switch chunkMode {
			case 1:
				step = 1
			case 2:
				step = 1 + rng.Intn(23)
			}
			end := min(pos+step, len(buf))
			if _, err := s.Feed(buf[pos:end], end == len(buf)); err != nil {
				t.Fatalf("%s obs=%v mode=%d: %v", name, observeActions, chunkMode, err)
			}
			clear(buf[pos:end])
			pos = end
			if s.Coverage().Done {
				break
			}
		}
		if !s.Coverage().Done {
			t.Fatalf("%s mode=%d: session did not finish", name, chunkMode)
		}
		return out
	}

	det, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var ws sv.HTTPRegionWorkspace
	defer ws.Close()

	// Verify bit-exact parity across observeActions vs default, full/1-byte/random chunks,
	// fresh vs reused session, and detached scalar replay.
	for _, tc := range requests {
		raw := []byte(tc.raw)
		var fresh sv.FieldSession
		ref := collect(&fresh, tc.name, raw, true, 0)
		for _, mode := range []int{0, 1, 2} {
			got := collect(&reused, tc.name, raw, false, mode)
			if len(got) != len(ref) {
				t.Fatalf("%s mode=%d: field count %d != %d", tc.name, mode, len(got), len(ref))
			}
			for i := range ref {
				a, b := &got[i], &ref[i]
				if a.State != b.State || a.View != b.View || a.Identity != b.Identity ||
					a.Projection.RawStart != b.Projection.RawStart || a.Projection.RawEnd != b.Projection.RawEnd {
					t.Fatalf("%s mode=%d field=%d meta mismatch", tc.name, mode, i)
				}
				va, oka := a.Vector()
				vb, okb := b.Vector()
				if oka != okb {
					t.Fatalf("%s mode=%d field=%d ready mismatch %v != %v", tc.name, mode, i, oka, okb)
				}
				if oka {
					for d := range va {
						if math.Float32bits(va[d]) != math.Float32bits(vb[d]) {
							t.Fatalf("%s mode=%d field=%d dim=%d got=%v (%x) want=%v (%x)",
								tc.name, mode, i, d, va[d], math.Float32bits(va[d]), vb[d], math.Float32bits(vb[d]))
						}
					}
				}
				if mode == 0 && a.State == sv.FieldReady && a.Facts.Raw.HasTerminal {
					var replay projector.Projection
					if projector.IntoBound(&a.Facts, a.Facts.Role, a.View, &replay) && replay.Complete() {
						for d := range va {
							if math.Float32bits(replay.Vector[d]) != math.Float32bits(vb[d]) {
								t.Fatalf("%s field=%d detached replay dim=%d mismatch", tc.name, i, d)
							}
						}
					}
				}
			}
		}
		// Verify DetectInto stability across repeated reused calls on the same workspace.
		res1, err := det.DetectInto(raw, cfg, nil, &ws)
		if err != nil {
			t.Fatalf("%s DetectInto(1): %v", tc.name, err)
		}
		res2, err := det.DetectInto(raw, cfg, nil, &ws)
		if err != nil {
			t.Fatalf("%s DetectInto(2): %v", tc.name, err)
		}
		if res1.Alert != res2.Alert || res1.Review != res2.Review || res1.Incomplete != res2.Incomplete ||
			res1.Outcome != res2.Outcome || res1.Signals != res2.Signals || res1.Resolution != res2.Resolution {
			t.Fatalf("%s DetectInto reuse drift: %+v vs %+v", tc.name, res1, res2)
		}
		_ = ragel.RawView
	}
}
