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
	check(path, ClassReconScanner, true)
	check(name, ClassCMDi, true)
	check("The catalog includes `id` with `label` plus `details` fields for each item.", ClassCMDi, true)
	for _, sub := range [][2]string{
		{"https:", "http:"}, {"docs.", "docs-."}, {".test", "."}, {"docs.", ".docs."},
		{"[API reference]", "[]"}, {"[API reference]", "API reference]"}, {"[API reference]", "[API][reference]"},
		{"/help/", "/../"}, {"/help/", "/help//"}, {"ui)", "ui"}, {"ui)", "ui?q=1)"},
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
	for _, raw := range []string{"label", "`title", "`title x`", "`9`", "`id`", "`label` `", "`label` |"} {
		check(strings.Replace(name, "`label`", raw, 1), ClassCMDi, false)
	}
	check(name, ClassReconScanner, false)
	check(path, ClassCMDi, false)
}
