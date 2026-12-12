//go:build minirehs_regions

package secvec

import (
	"reflect"
	"strings"
	"testing"
)

func TestRegionContentMatchesRetainedFields(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var base HTTPRegionWorkspace
	defer base.Close()
	if w.SetContentMode(99) == nil || w.SetUserAgentCache(4) != nil {
		t.Fatal("invalid options")
	}
	if _, ok := w.RegionContent(0); ok {
		t.Fatal("exposed empty workspace")
	}
	for _, mode := range []ContentMode{ContentCompact, ContentDetailed, ContentOff} {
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
				if ok != (mode != ContentOff) {
					t.Fatal("content state leak")
				}
				if !ok {
					continue
				}
				if p.Mode != mode || !p.Scalar && p.Vector[0] == 0 || p.Scalar && p.Bytes > 0 && p.Shape == 0 {
					t.Fatal("unexpected content")
				}
				if f.Name == "id" && (!p.Scalar || p.Shape != ShapeNumber || p.Bytes != 3) {
					t.Fatal("incorrect scalar")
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
