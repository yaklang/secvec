//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

const eventReferenceDoc = `{"onclick":"blue","ref":"https://shop.example.test/books/list?q=blue&n=2#top","params":"onclick=blue","id":"catalog"}`

func TestEventReferenceBinding(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, opt := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for _, loc := range []secvec.ParamLocation{secvec.LocCookie, secvec.LocQuery, secvec.LocBody} {
			for d := 1; d <= 2; d++ {
				encode := func(x string) string {
					x = labelWire(x)
					if d == 2 {
						x = labelWire(x)
					}
					return x
				}
				for _, doc := range []string{eventReferenceDoc, `{"params":"onclick=blue","id":"catalog","ref":"https://shop.example.test/","onclick":"blue"}`} {
					wire := eventSettingsWire(loc, "settings", encode(doc), "")
					old, e := f.FilterInto(wire, cfg, nil, w)
					if e != nil || !old.Alert || old.Resolution != 0 {
						t.Errorf("%s legacy: %v %v", loc, old.Alert, e)
					}
					r, e := f.ScreenInto(wire, cfg, nil, w)
					if e != nil || r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedMetadata || r.ScoredValues != 1 || r.ValueTrees == 0 || r.Attribution != (secvec.HTTPAttribution{}) {
						t.Errorf("mode=%d loc=%s depth=%d bytes=%d base=%t alert=%t review=%t resolved=%v scored=%d err=%v", opt.Mode, loc, d, len(doc), r.BaseAlert, r.Alert, r.Review, r.Resolution, r.ScoredValues, e)
					}
				}
				raw := eventSettingsWire(loc, "settings", encode(strings.Replace(eventReferenceDoc, "=blue\"", "=paint()\"", 1)), "")
				r, err := f.ScreenInto(raw, cfg, nil, w)
				if err != nil || !r.Alert || r.Resolution != 0 {
					t.Errorf("lost independent call: %v", err)
				}
			}
		}
	}
}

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
