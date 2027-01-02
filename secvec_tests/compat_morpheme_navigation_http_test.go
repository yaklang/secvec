//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeRouteFraming(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	dst := url.QueryEscape("//static.pages.invalid/icons")
	path := "/go?to=" + dst
	for _, s := range []string{path, "https://shop.example.test" + path} {
		b := bulkRequest("text/plain", s)
		r, sh, fields, err := e.TraceHTTPInto(b, w)
		i := bytes.Index(b, []byte(dst))
		if err != nil || !r.Alert || r.Review || !r.Coverage.Complete ||
			r.Attribution == string(secvec.HTTPAlertMorpheme) && (sh.WouldBlock() || r.Uncertainty&secvec.RequiresFieldContext == 0) ||
			r.Family != secvec.ClassOpenRedirect || !r.Evidence.Localized || r.Evidence.Start != i || r.Evidence.End != i+len(dst) ||
			len(fields) != 1 || !fields[0].Attributed || !bytes.Equal(fields[0].Raw, []byte(s)) {
			t.Errorf("whole text %q: %+v, %d fields (%v)", s, r, len(fields), err)
		}
	}
	for _, b := range [][]byte{
		bulkRequest("text/plain", "/store?product="+dst),
		bulkRequest("text/plain", path+"&image=icon"),
		bulkRequest("text/plain", path+"+label"),
		bulkRequest("application/x-www-form-urlencoded", path),
		bulkRequest("text/plain", "caption "+path),
		bulkRequest("text/markdown", path),
		bulkRequest("text/plain", path+"\n"),
		bulkRequest("application/json", `{"path":"/go?to=","text":"`+dst+`"}`),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nReferer: " + path + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + path + "\r\n\r\n"),
	} {
		r, sh, _, err := e.TraceHTTPInto(b, w)
		if err != nil || r.Attribution == string(secvec.HTTPAlertMorpheme) && r.Family == secvec.ClassOpenRedirect || sh.WouldBlock() {
			t.Errorf("unexpected route recovery for %q: %+v (%v)", b, r, err)
		}
	}
}
