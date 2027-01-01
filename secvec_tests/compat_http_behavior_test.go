//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestScreenBehaviorIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, hdr := range []string{
		"Cookie: message=on_toast.notice",
		"Referer: https://west-coast.example/",
		"Cookie: value=example.oastify.com.example",
		"Cookie: value=example.oastify.company",
		"Cookie: value=oastify.com",
		"Cookie: value=example.oastify.com%252eother",
		"Cookie: value=example.oastify.com%25",
		"Cookie: a=x|echo 'a'; b=x|echo \"b\"",
		"X-Example: cats|sleep peacefully",
		"Cookie: theme=check.; site=oastify.com",
		"Cookie: check.oastify.com=normal",
		"X-Example: SELECT a FROM products",
		"Cookie: v=1%20union; v=select%20null",
		"Cookie: a=style=width:expression(; b=confirm(2))",
		"Cookie: a=href%3Djavascript%3A; b=confirm%282%29",
		"X-Note: style=width:expression(\r\nX-Value: confirm(2))",
		"Cookie: v=plain%60%27%22; v=%24%25%7b%7b",
		"X-Example: {{ user.title }}",
		"Accept: text/html,application/xhtml+xml,*/*;q=0.8",
	} {
		r, err := f.ScreenInto([]byte("GET / HTTP/1.1\r\n"+hdr+"\r\n\r\n"), cfg, nil, w)
		if err != nil || r.Evidence != (secvec.HTTPBehaviorEvidence{}) {
			t.Errorf("%q fabricated evidence %+v err=%v", hdr, r.Evidence, err)
		}
		if (strings.Contains(hdr, "toast") || strings.Contains(hdr, "coast")) && (r.Alert || r.Review) {
			t.Errorf("ordinary word escalated for %q", hdr)
		}
	}
}
