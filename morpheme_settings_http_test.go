//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMorphemeSettingRoles(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const doc = "<configuration>\r\n  <appSettings><add value=\"Graphite\" key=\"theme\"/></appSettings>\r\n</configuration>"
	const opts = "[General]\r\nmemory_limit = 32M\r\nmax_input_vars=512\n"
	frame := func(mode, s string) []byte {
		b, err := FrameModeBytes(mode, s)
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
			if err != nil || x.Alert || x.Review || x.Incomplete || x.BaseAlert && x.Resolution != HTTPResolvedMetadata || x.Attribution.Source != "" {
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
			if err != nil || x.Resolution&HTTPResolvedMetadata != 0 || (j == 0 || j == 11) && !x.Alert {
				t.Errorf("%s case %d base=%v alert=%v resolution=%v err=%v", tc.name, j, x.BaseAlert, x.Alert, x.Resolution, err)
			}
		}
	}
}

func TestMorphemeSettingValues(t *testing.T) {
	w := morpheme.NewWorkspace()
	closed := func(s string) bool {
		w.Reset(morpheme.DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		r := w.CompleteLayout()
		return scalarSettings(r) || passiveElements(r)
	}
	const head = "</files></defaultDocument></system.webServer></configuration>"
	const root = "<configuration><system.webServer><defaultDocument><files>"
	const page = root + "<clear/><add value=\"start.htm\"/>" + head
	const asset = "<configuration><system.webServer><staticContent><mimeMap mimeType=\"image/png\" fileExtension=\".png\"/></staticContent></system.webServer></configuration>"
	for _, s := range []string{page, asset, "max_execution_time=25\npost_max_size = 1G\n", "<?xml version=\"1.0\"?>\n" + page} {
		if !closed(s) {
			t.Errorf("lost record %q", s)
		}
	}
	for _, s := range []string{"display_errors=on", "post_max_size=3M extra", "max_input_vars=2\nmax_input_vars=3", "memory_limit=\n25M", "[Main]", "memory_limit=1.5", "memory_limit=1 K",
		root + "<clear/>" + head, strings.Replace(page, "start.htm", "entry.dat", 1), strings.Replace(page, "start.htm", "assets/start.htm", 1),
		strings.Replace(page, "<clear/>", "<clear/><extra/>", 1), strings.Replace(page, "<add", "<add other=\"y\"", 1),
		strings.Replace(asset, ".png", ".txt", 1), strings.Replace(asset, ".png", "entry.png", 1), page + "note",
		"<configuration><appSettings><add value=\"Blue\" value=\"Red\"/></appSettings></configuration>"} {
		if closed(s) {
			t.Errorf("unexpected proof for %q", s)
		}
	}
}
