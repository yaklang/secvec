package secvec

import (
	"encoding/base64"
	"net/url"
	"testing"
)

func TestEncodedBrowserDocument(t *testing.T) {
	data := func(body string) string {
		return "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(body))
	}
	for _, body := range []string{"<script>confirm(23)</script>", "<svg onload=\"confirm(23)\">"} {
		for _, s := range []string{body, data(body)} {
			if encodedBrowserDocument([]byte(s), false) != (body != s) {
				t.Errorf("wrong raw disposition %q", s)
			}
			v := s
			for depth := 1; depth <= 4; depth++ {
				v = url.PathEscape(v)
				if !encodedBrowserDocument([]byte(v), true) {
					t.Errorf("lost level %d in %q", depth, s)
				}
			}
			if encodedBrowserDocument([]byte(url.PathEscape(v)), true) {
				t.Errorf("exceeded decode cap")
			}
		}
	}
	for _, s := range []string{"<script>confirm(23)", "Example <script>confirm(23)</script>", "<span>prompt(9)</span>", "<script type='text/plain'>confirm(23)</script>", "<script>confirm(23)</script> details", "<body onload='unrelated(3)'>", "<body onload='prompt(4)' disabled>", "<img alt='prompt(3)'>", "<script>confirm(23)\x00</script>"} {
		if encodedBrowserDocument([]byte(data(s)), false) || encodedBrowserDocument([]byte(url.PathEscape(s)), true) {
			t.Errorf("promoted incomplete or inert input %q", s)
		}
	}
	if encodedBrowserDocument([]byte(data("<script>confirm(23)</script>")+"="), false) {
		t.Error("accepted excess padding")
	}
}
