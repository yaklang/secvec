//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestScreenTemplateContext(t *testing.T) {
	f, cfg, w := screenWorker(t)
	run := func(s string) secvec.HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(s), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	const start = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const call = `{{i18n.tr "menu.checkout"}}`
	const icon = `{{svg "icon-save" 16 "small mt-2"}}`
	const quote = `{{i18n.tr \"menu.checkout\"}}`
	const label = `<button class=\"caption\">{{i18n.tr \"menu.checkout\"}}</button>`
	const xml = "POST / HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n"
	const caption = `<label>&lt;button class="caption"&gt;{{i18n.tr "menu.checkout"}}&lt;/button&gt;</label>`
	enc := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	query := func(s string) string { return "GET /?q=" + enc(s) + " HTTP/1.1\r\n\r\n" }
	for _, wire := range []string{
		query(call), start + `{"value":"` + quote + `"}`,
		query(icon), start + `{"value":"{{svg \"icon-save\" 16 \"small mt-2\"}}"}`,
		"GET / HTTP/1.1\r\nCookie: label=" + enc(icon) + "\r\n\r\n",
		start + `{"value":"` + label + `"}`, start + `{"` + label + `":true}`,
		start + `{"value":"\n\t` + label + `\r\n"}`,
		start + `{"` + label + `\t":true}`,
		xml + caption,
		"GET / HTTP/1.1\r\nCookie: title=" + enc(call) + "\r\n\r\n",
	} {
		r := run(wire)
		if r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedTemplate {
			t.Errorf("wire %q alert %t base %t review %t incomplete %t resolution %d", wire, r.Alert, r.BaseAlert, r.Review, r.Incomplete, r.Resolution)
		}
	}
	for _, wire := range []string{
		query(quote), query(enc(call)), query(call + "{{"), query(call + " {{var}}"), query(call + "{{other()}}"), start + `{"q":"` + quote + `"`,
		start + `{"q":"` + quote + `","q":"{{x()}}"}`,
		query(label),
		query(icon + "{{other()}}"), query(icon + "<script>run()</script>"),
		query(enc(icon)), query(icon + "%00"), start + `{"value":"{{svg \"icon-save\" 16 .Class}}"}`,
		"GET /?redirect=" + enc(icon) + " HTTP/1.1\r\n\r\n",
		"GET /?" + enc(icon) + "=1 HTTP/1.1\r\n\r\n",
		"GET / HTTP/1.1\r\nX-Label: " + icon + "\r\n\r\n",
		"GET /?label=" + enc(icon) + "&address=example.oastify.com HTTP/1.1\r\n\r\n",
		start + `{"q":"` + label + `\\more"}`,
		start + `{"q":"` + label + `\\n"}`,
		start + `{"q":"` + label + `\f"}`,
		start + `{"q":"` + label + "\t\"}",
		start + `{"q":"` + label + `\u0022"}`,
		start + `{"q":"` + label + `%22"}`,
		start + `{"q":"` + label + `{{other()}}"}`,
		start + `{"q":"` + label + `<script src=\"//example.invalid/app.js\"></script>"}`,
		start + `{"q":"` + label + `","address":"example.oastify.com"}`,
		start + `{"` + label + `":"{{other()}}"}`,
		strings.Replace(xml, "application/xml", "text/plain", 1) + caption,
		xml + strings.Replace(caption, "&gt;", "&#62;", 1),
		xml + strings.Replace(caption, "&lt;", "&amp;lt;", 1),
		xml + strings.Replace(caption, "caption", "caption%20", 1),
		xml + strings.Replace(caption, "</label>", "&lt;script src='//example.invalid/app.js'&gt;&lt;/script&gt;</label>", 1),
		xml + strings.Replace(caption, "</label>", "<xi:include/></label>", 1),
		xml + strings.Replace(caption, "</label>", "{{other()}}</label>", 1),
		xml + strings.Replace(caption, "caption", "example.oastify.com", 1),
	} {
		if r := run(wire); r.Resolution&secvec.HTTPResolvedTemplate != 0 {
			t.Errorf("invalid resolution for %q", wire)
		}
	}
	const callback = "example.oastify.com"
	wire := "GET /?label=" + enc(call) + "&address=" + callback + " HTTP/1.1\r\n\r\n"
	if r := run(wire); !r.Alert || r.Resolution != 0 {
		t.Error("display label affected an unrelated field")
	}
}

func TestPugExtensionCue(t *testing.T) {
	// The cue is a case-insensitive substring. Validation of the
	// surrounding template and the extension boundary happens later.
	for _, name := range []string{"", ".PuG", ".JaDe", "..x.PUG...asset", "....JaDe\n", ".pugx", ".Jad", ".P.u.g", "pug", "a\x00.JADE."} {
		b := []byte(name)
		check := func() {
			lo, _ := vecplan.FieldLexicon().Matches(b)
			if got, want := lo&(1<<vecplan.LexPugExt) != 0, containsAnyFold(b, ".pug", ".jade"); got != want {
				t.Fatalf("extension in %q = %t, want %t", b, got, want)
			}
		}
		check()
		for i, c := range b {
			for x := 0; x < 256; x++ {
				b[i] = byte(x)
				check()
			}
			b[i] = c
		}
	}
}
