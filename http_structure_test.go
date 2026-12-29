//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestScreenJSONTypeScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, _ := DefaultHTTPDetector()
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	const schema = `"@context":"https://schema.example/"`
	const leaf = `"@type":"Product"`
	for _, tc := range []struct {
		body string
		n    int
	}{
		{`{` + schema + `,` + leaf + `}`, 1},
		{`{"rows":[{` + leaf + `},{"items":[{` + leaf + `}]}],` + schema + `}`, 2},
		{`[{"rows":[{` + leaf + `}]},{` + schema + `}]`, 0},
		{`{"x":{` + leaf + `},"y":{` + schema + `}}`, 0},
		{`{` + schema + `,"x":{"@context":null,` + leaf + `}}`, 0},
		{`{` + schema + `,"x":{"@context":"ftp://schema.example",` + leaf + `}}`, 0},
		{`{` + schema + `,"@type":"com.example.Product"}`, 0},
		{`{` + schema + `,` + schema + `,` + leaf + `}`, 0},
		{`{` + schema + `,` + leaf + `,` + leaf + `}`, 0},
		{`{` + leaf + `}`, 0},
	} {
		r, err := d.DetectInto([]byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"+tc.body), cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatal(err, r.Regions.Stats)
		}
		names, types := 0, 0
		for _, f := range r.Regions.Fields {
			if f.Name == "@type" {
				types++
				if f.Identifier {
					names++
				}
			}
		}
		if names != tc.n || types != 2*strings.Count(tc.body, `"@type"`) {
			t.Fatal(tc.body, "identifiers", names, "total type fields", types)
		}
	}
	for _, ctx := range []string{"https://a", "https://127.0.0.1", "https://.a.b/", "http://a..example", "http://a-.example", "https://usr@a.example", "https://a.example/path", "https://a.example/#", "http://" + strings.Repeat("a", 64) + ".example"} {
		if simpleJSONContext([]byte(ctx)) {
			t.Fatal("invalid context", ctx)
		}
	}
}
