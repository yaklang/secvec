//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestScreenPolicyReport(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const header = "POST /collect HTTP/1.1\r\nHost: report.example.test\r\nContent-Type: application/csp-report\r\n\r\n"
	const report = `{"csp-report":{"blocked-uri":"wss://127.0.0.1:8400/","column-number":4,"disposition":"enforce","document-uri":"blob","effective-directive":"connect-src","line-number":8,"original-policy":"default-src 'none'; connect-src 'self' https://example.test","referrer":"","script-sample":"","source-file":"blob","status-code":0,"violated-directive":"connect-src"}}`
	check := func(raw string, ok bool) secvec.HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(raw), cfg, nil, w)
		if err != nil || (r.Signals&secvec.HTTPReportedResource != 0) != ok || ok && (r.Alert || r.Incomplete || r.Review || r.Resolution != secvec.HTTPResolvedMetadata) {
			t.Fatalf("report accepted=%v alert=%v review=%v partial=%v signals=%d resolution=%d err=%v", ok, r.Alert, r.Review, r.Incomplete, r.Signals, r.Resolution, err)
		}
		return r
	}
	check(header+report, true)
	check(strings.Replace(header, "/collect ", "/collect?stream=42 ", 1)+report, true)
	for _, change := range [][2]string{
		{"POST ", "PUT "}, {"application/csp-report", "application/json"},
		{"/collect ", "/collect?u=https%3A%2F%2Fexample.test "},
		{"/collect ", "/collect?a=1&b=2 "},
		{`"status-code":0`, `"status-code":"0"`},
		{`"status-code":0`, `"status-code":0,"status-code":0`},
		{`"script-sample":""`, `"script-sample":"untrusted text"`},
		{`"document-uri":"blob"`, `"document-uri":"data"`},
		{`"source-file":"blob"`, `"source-file":"blob","next":null`},
		{`"status-code":0`, `"status-code":0,"extra":{}`},
		{`"csp-report":`, `"more":{},"csp-report":`},
		{`"csp-report":`, `"csp-report":{},"csp-report":`},
		{"127.0.0.1:8400/", "127.0.0.1:8400/private"},
		{"127.0.0.1:8400/", "127.0.0.1:0/"},
		{"127.0.0.1:8400/", "192.0.2.5:443/"},
		{"connect-src 'self'", "default-src 'self'"},
		{"connect-src 'self'", `connect-src \u0027self'`},
		{"connect-src 'self'", "connect-src 'self'; connect-src 'none'"},
		{"default-src", "default-src()"},
	} {
		check(strings.Replace(header+report, change[0], change[1], 1), false)
	}
	if r := check(strings.Replace(header+report, `"script-sample":""`, `"script-sample":"check.oastify.com"`, 1), false); !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback {
		t.Fatal("lost independent evidence in sample")
	}
	if r := check(header+report+"{}", false); !r.Incomplete {
		t.Fatal("trailing object accepted")
	}
	check(header+report, true)
	cfg.Limits.MaxRegions = 2
	if r := check(header+report, false); !r.Incomplete {
		t.Fatal("missing coverage flag")
	}
}
