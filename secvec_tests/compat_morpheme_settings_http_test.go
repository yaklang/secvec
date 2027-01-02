//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeSettingRoles(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const doc = "<configuration>\r\n  <appSettings><add value=\"Graphite\" key=\"theme\"/></appSettings>\r\n</configuration>"
	const opts = "[General]\r\nmemory_limit = 32M\r\nmax_input_vars=512\n"
	frame := func(mode, s string) []byte {
		b, err := secvec.FrameModeBytes(mode, s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	quote := func(s string) string { v, _ := json.Marshal(s); return string(v) }
	for _, tc := range []struct{ name, text string }{{"php.ini", opts}, {"web.config", doc}} {
		body := "content=" + url.QueryEscape(tc.text)
		label := "filename=" + tc.name
		for mode, raw := range [][]byte{
			frame("form", body+"&"+label),
			frame("query", label+"&"+body),
			frame("json", "{\"content\":"+quote(tc.text)+",\"file\":"+quote(tc.name)+"}"),
		} {
			x, err := f.ScreenInto(raw, cfg, nil, w)
			if err != nil || x.Alert || x.Review || x.Incomplete || x.BaseAlert && x.Resolution != secvec.HTTPResolvedMetadata || x.Attribution.Source != "" {
				t.Errorf("metadata %s mode=%d base=%v alert=%v review=%v resolution=%v err=%v", tc.name, mode, x.BaseAlert, x.Alert, x.Review, x.Resolution, err)
			}
		}
		// Reuse the same worker across role changes and invalid siblings.
		for j, raw := range [][]byte{
			frame("query", label),
			frame("form", label+"&"+body+"&content=more"),
			frame("query", label+"&"+body+"&file=another.txt"),
			frame("query", "path="+tc.name+"&"+body),
			frame("form", label+"&"+body+"&action=read"),
			frame("form", label+"&"+body+"&ts=%0A"),
			frame("form", label+"&content="+url.QueryEscape(url.QueryEscape(tc.text))),
			frame("query", label+"&"+body+"extra"),
			frame("json", "[{\"filename\":"+quote(tc.name)+"},{\"content\":"+quote(tc.text)+"}]"),
			frame("json", "{\"file\":"+quote(tc.name)+",\"content\":"+quote(tc.text)+",\"content\":null}"),
			frame("json", "{\"file\":"+quote(tc.name)+",\"entry\":{\"content\":"+quote(tc.text)+"}}"),
			frame("form", label+"&content="+url.QueryEscape(pageMapping)),
			frame("query", label+"&"+body+"&ts=2&t=3"),
			frame("query", label+"&"+body+"&content="),
			frame("form", label+"&"+body+"&filename"),
			frame("json", `{"filename":`+quote(tc.name)+`,"content":`+quote(tc.text)+`,"file":{}}`),
			[]byte("GET /download?" + label + "&" + body + " HTTP/1.1\r\nHost: example.test\r\n\r\n"),
			[]byte("POST /?" + label + " HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 16\r\n\r\ncontent=size%3D2"),
			frame("json", `{"filename":"web.config","content":`+strings.Replace(quote(doc), "theme", `\u0074heme`, 1)+`}`),
			frame("json", `{"filename":`+quote(tc.name)+`,"content":`+quote(tc.text)+`,"\u0066ile":null}`),
		} {
			x, err := f.ScreenInto(raw, cfg, nil, w)
			if err != nil || x.Resolution&secvec.HTTPResolvedMetadata != 0 || (j == 0 || j == 11) && !x.Alert {
				t.Errorf("%s case %d base=%v alert=%v resolution=%v err=%v", tc.name, j, x.BaseAlert, x.Alert, x.Resolution, err)
			}
		}
	}
}
