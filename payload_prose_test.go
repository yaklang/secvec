package secvec

import (
	"strings"
	"testing"
)

func TestPayloadInlineReference(t *testing.T) {
	const (
		link = "See the [API reference](https://docs.example.test/help/swagger-ui) for a complete list of data types."
		path = "The interactive catalog is available at `/help/swagger-ui` for everyone on the team."
		name = "The catalog includes an `id` field with a `label` field for each item."
	)
	check := func(raw, family string, want bool) {
		t.Helper()
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() {
			t.Fatalf("scan failed %v", s.err)
		}
		if got := s.inlineReference(family); got != want {
			t.Errorf("reference for %q as %s = %t, want %t", raw, family, got, want)
		}
		if want {
			s.sum.hardExploit = true
			if s.inlineReference(family) {
				t.Errorf("ignored corroborating evidence in %q", raw)
			}
		}
	}
	check(link, ClassReconScanner, true)
	check(strings.Replace(link, "ui)", "ui/)", 1), ClassReconScanner, true)
	check("交互式接口文档中有一份说明，路径为 `/openapi.json`。", ClassReconScanner, true)
	check("For details see `/help`, `/help/swagger-ui` in our documentation.", ClassReconScanner, true)
	check("For details see `/help/swagger-ui`, `/help` in our documentation.", ClassReconScanner, true)
	check(path, ClassReconScanner, true)
	check(name, ClassCMDi, true)
	check(strings.Replace(name, "label", "item-display-name", 1), ClassCMDi, true)
	check("The catalog includes `id` with `label` plus `details` fields for each item.", ClassCMDi, true)
	for _, sub := range [][2]string{
		{"https:", "http:"}, {"docs.", "docs-."}, {".test", "."}, {"docs.", ".docs."},
		{"[API reference]", "[]"}, {"[API reference]", "API reference]"}, {"[API reference]", "[API][reference]"},
		{"/help/", "/../"}, {"/help/", "/help//"}, {"ui)", "ui"}, {"ui)", "ui?q=1)"},
		{"ui)", "ui//)"}, {"ui)", "ui.)"}, {"ui)", "ui-)"}, {"ui)", "ui/../)"},
		{"swagger-ui", "swagger-ui/swagger.json"}, {" for", "\nfor"},
	} {
		check(strings.Replace(link, sub[0], sub[1], 1), ClassReconScanner, false)
	}
	for _, raw := range []string{
		"/swagger-ui", strings.ReplaceAll(path, "`", ""), path + " `", link + " `/index`",
		link + " and /openapi.json", link + "%20", link + strings.Repeat(" ", inlineLimit),
		"See the /swagger-ui reference for the complete list of types at `/help/index`.",
	} {
		check(raw, ClassReconScanner, false)
	}
	for _, raw := range []string{"label", "`title", "`title x`", "`9`", "`id`", "`label` `", "`label` |", "`-label`", "`a--b`", "`a-`"} {
		check(strings.Replace(name, "`label`", raw, 1), ClassCMDi, false)
	}
	check(name, ClassReconScanner, false)
	check(path, ClassCMDi, false)
	const example = "The `--base-url` option appears in our catalog with the example `http://localhost:8080/docs/`."
	const port = "The local examples show `http://localhost:8080` with the port `:8080` in this section."
	check(example, ClassSSRF, true)
	check(port, ClassSSRF, true)
	for _, sub := range [][2]string{
		{"--base-url", "url"}, {"--base-url", "--"}, {"--base-url", "--base--url"},
		{"localhost", "localhost.example.test"}, {"/docs/", "/../"}, {"/docs/", "//"},
		{"/docs/", "/docs?q=x"}, {"8080", "0"}, {"8080", "65536"}, {"8080", "08"},
		{"example ", "example -- "}, {"catalog", "catalog /help"}, {"catalog", "catalog localhost:"},
	} {
		check(strings.Replace(example, sub[0], sub[1], 1), ClassSSRF, false)
	}
	check(strings.Replace(port, "8080", "8081", 1), ClassSSRF, false)
	check(strings.ReplaceAll(port, "`", ""), ClassSSRF, false)
}
