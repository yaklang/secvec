//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestRegionContentMatchesRetainedFields(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var base secvec.HTTPRegionWorkspace
	defer base.Close()
	if w.SetContentMode(99) == nil || w.SetUserAgentCache(4) != nil {
		t.Fatal("invalid options")
	}
	if _, ok := w.RegionContent(0); ok {
		t.Fatal("exposed empty workspace")
	}
	for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed, secvec.ContentOff} {
		if err := w.SetContentMode(mode); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{"id=123&text=over%20the%20moon&color=ultra_red", "text=" + strings.Repeat("abc", 16) + "&t=10", "q=go", "title=abc%20def%20hello&x=3%20plus%201", "q=%00"} {
			raw := []byte("GET /docs?" + q + " HTTP/1.1\r\nHost: docs.example\r\nCookie: color=blue; pref=theme%3Ddark\r\n\r\n")
			want, e := d.DetectInto(raw, cfg, nil, &base)
			got, err := d.DetectInto(raw, cfg, nil, w)
			if e != nil || err != nil || !reflect.DeepEqual(want, got) {
				t.Fatal("changed detection", e, err)
			}
			for j, f := range got.Regions.Fields {
				p, ok := w.RegionContent(j)
				both, observed := w.RegionContentViews(j)
				if observed != ok || both.Raw != p {
					t.Fatal("views selected a different lane")
				}
				if ok != (mode != secvec.ContentOff) {
					t.Fatal("content state leak")
				}
				if !ok {
					continue
				}
				if p.Mode != mode || !p.Scalar && p.Vector[0] == 0 || p.Scalar && p.Bytes > 0 && p.Shape == 0 {
					t.Fatal("unexpected content")
				}
				if f.Name == "id" && (!p.Scalar || p.Shape != secvec.ShapeNumber || p.Bytes != 3) {
					t.Fatal("incorrect scalar")
				}
				if p.Scalar && (both.NormalizedBytes != 0 || both.Normalized != (secvec.NormalizedContentVector{})) {
					t.Fatal("scalar inherited another field's decoded vector")
				}
				if !p.Scalar {
					if _, err := p.Vector.Scores(); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, ok := w.RegionContent(len(got.Regions.Fields)); ok {
				t.Fatal("stale slot")
			}
		}
	}
}

func TestRetainedContentViews(t *testing.T) {
	filter, cfg, w := screenWorker(t)
	const sql = "select%20name%20from%20books%20where%20id%3d1%3b"
	want, err := secvec.EmbedContentViews([]byte(sql))
	if err != nil || want.NormalizedBytes == 0 {
		t.Fatal("test record unavailable", err)
	}
	for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
		if err := w.SetContentMode(mode); err != nil {
			t.Fatal(err)
		}
		for _, header := range []string{
			"/?q=" + sql + "&i=19 HTTP/1.1\r\nHost: example.test",
			"/ HTTP/1.1\r\nHost: example.test\r\nCookie: theme=light; q=" + sql,
		} {
			raw := []byte("GET " + header + "\r\n\r\n")
			for _, limit := range []int{4096, 14, 4096} {
				cfg.MaxDecodeBytes = limit
				r, err := filter.ScreenInto(raw, cfg, nil, w)
				if err != nil || r.Incomplete != (limit < len(sql)) {
					t.Fatal("invalid decode budget accounting", limit, err)
				}
				seen := false
				for j, field := range r.Regions.Fields {
					if field.Name != "q" {
						continue
					}
					seen = true
					v, ok := w.RegionContentViews(j)
					if !ok || v.Incomplete != r.Incomplete || v.Raw.Bytes != len(sql) {
						t.Fatal("lost coverage", field.Location)
					}
					if v.Incomplete {
						if v.Normalized != (secvec.NormalizedContentVector{}) || v.NormalizedBytes != 0 {
							t.Fatal("partial decode became evidence of content type")
						}
					} else if v.Normalized != want.Normalized || v.NormalizedBytes != want.NormalizedBytes {
						t.Fatal("wrong normalized field", field.Location)
					}
				}
				if !seen {
					t.Fatal("expected the encoded value in top K")
				}
				if _, ok := w.RegionContentViews(len(r.Regions.Fields)); ok {
					t.Fatal("stale view after workspace reuse")
				}
			}
		}
	}
}
