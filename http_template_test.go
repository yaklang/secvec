//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"
)

func TestScreenTemplateContext(t *testing.T) {
	f, cfg, w := screenWorker(t)
	run := func(s string) HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(s), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	const start = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const call = `{{i18n.tr "menu.checkout"}}`
	const quote = `{{i18n.tr \"menu.checkout\"}}`
	enc := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	query := func(s string) string { return "GET /?q=" + enc(s) + " HTTP/1.1\r\n\r\n" }
	for _, wire := range []string{query(call), start + `{"value":"` + quote + `"}`, "GET / HTTP/1.1\r\nCookie: title=" + enc(call) + "\r\n\r\n"} {
		r := run(wire)
		if r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != HTTPResolvedTemplate {
			t.Errorf("wire %q alert %t base %t review %t incomplete %t resolution %d", wire, r.Alert, r.BaseAlert, r.Review, r.Incomplete, r.Resolution)
		}
	}
	for _, wire := range []string{
		query(quote), query(enc(call)), query(call + "{{"), query(call + " {{var}}"), query(call + "{{other()}}"), start + `{"q":"` + quote + `"`,
		start + `{"q":"` + quote + `","q":"{{x()}}"}`,
	} {
		if r := run(wire); r.Resolution&HTTPResolvedTemplate != 0 {
			t.Errorf("invalid resolution for %q", wire)
		}
	}
	const callback = "example.oastify.com"
	wire := "GET /?label=" + enc(call) + "&address=" + callback + " HTTP/1.1\r\n\r\n"
	if r := run(wire); !r.Alert || r.Resolution != 0 {
		t.Error("display label affected an unrelated field")
	}
}
