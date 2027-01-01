//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestHeaderAnomalyMarkHitCleanVsInjected(t *testing.T) {
	cases := []struct {
		name string
		role ragel.Role
		mask uint16
		val  string
		want bool
	}{
		{"clean-host", plans.HeaderHost, plans.MarkHost, "api.example.com:443", false},
		{"injected-host-quote", plans.HeaderHost, plans.MarkHost, "api.example.com'${jndi:ldap://x}", true},
		{"clean-accept", plans.HeaderAccept, plans.MarkParameter, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8", false},
		{"clean-accept-lang", plans.HeaderAcceptLanguage, plans.MarkValue, "en-US,en;q=0.9", false},
		{"clean-sec-ch-ua", plans.HeaderBrowser, plans.MarkQuoted, `"Chromium";v="124", "Not-A.Brand";v="99"`, false},
		{"clean-cache-control", plans.HeaderParameter, plans.MarkParameter, "max-age=0, no-cache", false},
		{"injected-te", plans.HeaderTransferEncoding, plans.MarkValue, `"chunked"`, true},
		{"injected-trust", plans.HeaderTrust, plans.MarkValue, "127.0.0.1' OR '1'='1", true},
	}
	for _, tc := range cases {
		m := ragel.BuildByteSetMask(tc.val)
		if got := plans.HeaderAnomalyMarkHit(tc.role, tc.mask, m); got != tc.want {
			t.Errorf("%s: HeaderAnomalyMarkHit = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCookieLedgerSaturationDoesNotMarkIncomplete(t *testing.T) {
	var b strings.Builder
	b.WriteString("GET /items HTTP/1.1\r\nHost: example.test\r\nCookie: ")
	for i := 0; i < 75; i++ {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "ck_%02d=val_%02d", i, i)
	}
	b.WriteString("\r\n\r\n")

	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var ws HTTPRegionWorkspace
	ws.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	r, err := det.DetectInto([]byte(b.String()), cfg, nil, &ws)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Regions.Stats.CookieNamesIncomplete {
		t.Fatalf("expected CookieNamesIncomplete=true for 75 distinct cookies")
	}
	if r.Incomplete {
		t.Fatalf("cookie duplicate-name ledger saturation must not mark request Incomplete (issues=%v)", r.Regions.CoverageIssues())
	}
	if r.Alert {
		t.Fatalf("expected clean 75-cookie request not to alert (src=%s)", r.Attribution.Source)
	}
}
