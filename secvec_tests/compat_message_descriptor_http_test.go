//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"reflect"
	"strconv"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMessageDescriptorFieldOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const rows = `[["content-length","14"],["Content-Length",27]]`
	const msg = `{"body":"sample","headers":` + rows + `}`
	for i, req := range [][]byte{
		bulkRequest("application/json", msg),
		bulkRequest("application/json", `{"request":`+msg+`}`),
		bulkRequest("application/json", `{"message":`+strconv.Quote(msg)+`}`),
		bulkRequest("application/x-www-form-urlencoded", "field="+url.QueryEscape(msg)),
		[]byte("GET /?record=" + url.QueryEscape(msg) + " HTTP/1.1\r\nHost: example.test\r\n\r\n"),
	} {
		_, s, r, err := d.ShadowResultInto(req, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || !r.Alert || r.Family != secvec.ClassHTTPSmuggling || r.Review || !r.Coverage.Complete ||
			r.Uncertainty&secvec.RequiresFieldContext == 0 || !r.Evidence.Localized || r.Evidence.End <= r.Evidence.Start ||
			r.Evidence.End > len(req) || string(req[r.Evidence.Start:r.Evidence.End]) != "27" || s.WouldBlock() {
			t.Errorf("mode %d alert %t family %q source %s uncertainty %d span %v block %t err %v", i, r.Alert, r.Family, r.Attribution, r.Uncertainty, r.Evidence, s.WouldBlock(), err)
		}
		_, cs, cr, err := d.ShadowResultWithCandidatesInto(req, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(s, cs) || !reflect.DeepEqual(r, cr.DetectionResult) {
			t.Errorf("mode %d changed with candidates", i)
		}
	}
	for i, body := range []string{
		`{"headers":[["Content-Length",14],["Content-Length","014"]],"body":"short"}`,
		`{"headers":[["Content-Length",27],["Content-Length",false]],"body":"sample"}`,
		`{"body":"abc","headers":{"Content-Length":-5.3}}`,
		`{"body":"abc","headers":{"Content-Length":-5e0}}`,
		`{"body":"abc","headers":{"Content-Length":-99999999999999999999999}}`,
		`{"headers":` + rows + `,"request":{"body":"sample"}}`,
		`{"headers":` + rows + `,"body":null}`,
		`{"items":[{"headers":` + rows + `},{"body":"sample"}]}`,
		`{"headers":[["Content-Length",14],["Content-Length",27],["extra"]],"body":"sample"}`,
		msg + " extra",
	} {
		_, _, r, err := d.ShadowResultInto(bulkRequest("application/json", body), cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || r.Family == secvec.ClassHTTPSmuggling {
			t.Errorf("unbound case %d family=%q err=%v", i, r.Family, err)
		}
	}
	cfg.Limits.MaxRegions = 1
	_, _, r, err := d.ShadowResultInto(bulkRequest("application/json", msg), cfg, nil, w, secvec.HTTPInputComplete)
	if err != nil || r.Family == secvec.ClassHTTPSmuggling || r.Coverage.Complete {
		t.Errorf("truncated field incorrectly owns evidence, coverage=%+v family=%q err=%v", r.Coverage, r.Family, err)
	}
}
