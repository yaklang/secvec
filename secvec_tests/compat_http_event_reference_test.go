//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

const eventReferenceDoc = `{"onclick":"blue","ref":"https://shop.example.test/books/list?q=blue&n=2#top","params":"onclick=blue","id":"catalog"}`

func TestEventReferenceIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, change := range [][2]string{
		{`"onclick":"blue",`, ""}, {`"onclick":"blue"`, `"onclick":"blue","onclick":"red"`},
		{`"onclick":"blue"`, `"onclick":"blue","ONCLICK":"blue"`},
		{`"blue"`, `"red"`}, {`"onclick"`, `"onblur"`}, {`"onclick"`, `"ONCLICK"`},
		{`"blue"`, `["blue"]`}, {`"ref"`, `"ONCLICK"`}, {`"ref"`, `"session"`}, {`"ref"`, `"next"`},
		{`"catalog"`, `"https://img.example.test/"`}, {`"catalog"`, `"onblur=blue"`},
		{`"catalog"`, `"catalog","other":"one"`}, {`"catalog"`, `"code()"`},
		{`"params"`, `"password"`}, {`"params"`, `"ref"`},
		{"=blue\"", "=blue.now\""}, {"=blue\"", "=blue()\""},
		{"https:", "file:"}, {"https:", ""}, {"https:", "https: "}, {"shop.example.test", "other@shop.example.test"},
		{"shop.example.test", "localhost"}, {"shop.example.test", "127.0.0.1"}, {"shop.example.test", "[::1]"},
		{"shop.example.test", "server.local"}, {"shop.example.test", "store.example.test:1234"},
		{"/books/", "/../"}, {"/books/", "//"}, {"/books/", "/%2f/"}, {"list?", "list(1)?"},
		{"q=blue", "q=blue()"}, {"q=blue", "q=https://second.example.test/"}, {"q=blue", "q=blue=other"},
		{"#top", "#top.n()"}, {"#top", "#"}, {"#top", "#top "},
	} {
		x := strings.Replace(eventReferenceDoc, change[0], change[1], 1)
		if x == eventReferenceDoc {
			t.Fatal("bad substitution", change)
		}
		for d := 1; d <= 2; d++ {
			x = labelWire(x)
			r, e := f.ScreenInto(eventSettingsWire(secvec.LocQuery, "settings", x, ""), cfg, nil, w)
			if e != nil || r.Resolution != 0 {
				t.Errorf("unexpected resolution for %q depth=%d: %d (%v)", change, d, r.Resolution, e)
			}
		}
	}
	single := labelWire(eventReferenceDoc)
	for _, pair := range [][2]string{
		{single, "&Settings=t"}, {single, "&%73ettings=t"}, {single, "&next=" + single}, {single, "&other=%00"},
		{strings.Replace(single, "%3A", "%253A", 1), ""}, {labelWire(labelWire(single)), ""}, {single + "%20", ""},
	} {
		r, e := f.ScreenInto(eventSettingsWire(secvec.LocQuery, "settings", pair[0], pair[1]), cfg, nil, w)
		if e != nil || r.Resolution != 0 {
			t.Errorf("unexpected resolution for ambiguous record: %d (%v)", r.Resolution, e)
		}
	}
	cfg.Limits.MaxBytes = 32
	r, e := f.ScreenInto(eventSettingsWire(secvec.LocQuery, "settings", single, ""), cfg, nil, w)
	if e != nil || !r.Incomplete || r.Resolution != 0 || (!r.Alert && !r.Review) {
		t.Fatal("truncation", e)
	}
}
