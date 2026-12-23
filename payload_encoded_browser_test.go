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

func TestFoldedBrowserActionOwnership(t *testing.T) {
	for _, s := range []string{
		"＜script type='module'＞confirm(38)＜/script＞",
		"＜img alt='>' src='/local' onerror='confirm(38)'＞",
		"＜SVG/onload=confirm(38)/＞",
		"＜input onfocus='confirm(38)' autofocus＞",
		"＜button autofocus onfocus='confirm(38)'＞＜/BUTTON＞",
		"＜iframe src='javascript:confirm(38)'＞＜/iframe＞",
		"＜span style='margin: expression(confirm(38));'＞",
	} {
		if p := foldedScalarProof([]byte(s)); p.family != ClassXSS || p.chain != "folded_browser_action" {
			t.Errorf("%q: %+v", s, p)
		}
	}
	for _, s := range []string{
		"＜script type='application/json'＞confirm(38)＜/script＞",
		"＜img alt='onerror=confirm(38)'＞",
		"＜img onerror='' onerror='confirm(38)'＞",
		"＜img onerror onerror='confirm(38)'＞",
		"＜img onerror='confirm(38)＞",
		"＜img alt='hello'＞＜img onfocus='confirm(38)'＞",
		"＜input onfocus='confirm(38)'＞",
		"＜input autofocus disabled onfocus='confirm(38)'＞",
		"＜button autofocus onfocus='confirm(38)'＞＜/select＞",
		"＜input value='javascript:confirm(38)'＞",
		"＜span style='color: red' title='expression(confirm(38))'＞",
		"＜span style='margin: expression(confirm(38);'＞",
		"＜iframe data-src='javascript:confirm(38)'＞",
	} {
		if p := foldedScalarProof([]byte(s)); p.family != "" {
			t.Errorf("inactive or incomplete %q: %+v", s, p)
		}
	}
}
