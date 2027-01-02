//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeLinePairTransport(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	const s = "note%0D%0ALink:%20<https://static.test/guide>;rel=help%0D%0A"
	const declared = "note\\r\\nData-\\u200bOwner: me"
	const nul = "note\\r\\n\\u0000Data-Owner: me"
	encoded := url.QueryEscape(s)
	for _, b := range [][]byte{
		bulkRequest("text/plain", s),
		bulkRequest("application/json", "{\"input\":\""+s+"\"}"),
		bulkRequest("application/json", "{\"input\":\""+declared+"\"}"),
		bulkRequest("application/json", "{\"input\":\""+nul+"\"}"),
		bulkRequest("application/x-www-form-urlencoded", "item="+encoded),
		[]byte("GET /?entry=" + encoded + " HTTP/1.1\r\nHost: site.test\r\n\r\n"),
	} {
		r, sh, fields, err := e.TraceHTTPInto(b, w)
		if err != nil || !r.Alert || r.Review || !r.Coverage.Complete || sh.WouldBlock() || r.Family != secvec.ClassCRLF || !r.Evidence.Localized ||
			r.Attribution == string(secvec.HTTPAlertMorpheme) && (!r.Evidence.Decoded || r.Uncertainty&secvec.RequiresFieldContext == 0) ||
			len(fields) != 1 || !fields[0].Attributed {
			t.Errorf("unbound transport observation %q %v %+v", b, err, r)
			continue
		}
		start := bytes.Index(b, fields[0].Raw)
		if start < 0 || r.Evidence.Start != start+4 || r.Evidence.End != start+len(fields[0].Raw) {
			t.Errorf("detached range %+v", r.Evidence)
		}
	}
	for _, b := range [][]byte{
		bulkRequest("text/markdown", s),
		bulkRequest("text/plain", "log: "+s),
		bulkRequest("application/json", "{\"name\":\"note%0D%0A\",\"link\":\"Link:%20<https://static.test/guide>;rel=help%0D%0A\"}"),
		bulkRequest("application/json", "{\"input\":\"note\\r\\nData-Owner: \\u0000me\"}"),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nAccept: " + s + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nUser-Agent: " + s + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nReferer: " + s + "\r\n\r\n"),
	} {
		r, sh, _, err := e.TraceHTTPInto(b, w)
		if err != nil || r.Attribution == string(secvec.HTTPAlertMorpheme) && r.Family == secvec.ClassCRLF || sh.WouldBlock() {
			t.Errorf("unexpected cross-field observation %q %v %+v", b, err, r)
		}
	}
}
