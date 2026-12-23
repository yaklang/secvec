package secvec

import (
	"strings"
	"testing"
)

func TestBrowserExpressionBinding(t *testing.T) {
	for _, gap := range []string{"", " ", "\t", "/* note */"} {
		for _, prop := range []string{"innerHTML", "outerHTML", "srcdoc"} {
			lhs := "panel." + prop
			expr := lhs + gap + "=" + gap + "location.hash"
			if got := browserExpression([]byte(expr)); got != "browser_html_assignment" {
				t.Errorf("lost relation %q: %q", expr, got)
			}
			for _, v := range []string{
				"log('" + expr + "')",
				lhs + gap + "==" + gap + "location.hash",
				lhs + " = sanitize(location.hash)",
				lhs + " = 'location.hash'",
				lhs + " = view; log(location.hash)",
				"show(" + lhs + ",location.hash)",
				"log(location.hash); " + lhs + " = text",
				lhs + " = entry.location.hash",
				lhs + " = location.hashValue",
				lhs + " /* location.hash */ = text",
				lhs + " = 'text'; // location.hash",
				lhs + " = (location.hash",
			} {
				if got := browserExpression([]byte(v)); got != "" {
					t.Errorf("unrelated tokens in %q: %q", v, got)
				}
			}
		}
	}
	for _, q := range []string{"panel.textContent = location.hash", "timer(function(){},location.hash)", "setTimeout(show, location.hash)", "panel.innerHTML = trustedURL", "constant = 'document.cookie'", "message = 'innerHTML'; render(location.hash)", "?callback=report.show", "a=" + strings.Repeat("(", 18) + "location.hash" + strings.Repeat(")", 18)} {
		if got := browserExpression([]byte(q)); got != "" {
			t.Errorf("promoted %q: %s", q, got)
		}
	}
}
