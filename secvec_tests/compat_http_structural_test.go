//go:build minirehs_regions

package secvec_tests

import (
	"fmt"

	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func FuzzStructureIsolation(f *testing.F) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	for i, sample := range []string{
		"GET /?lang=zh HTTP/1.1\r\n\r\n",
		"GET /?data=%7B%22item%22%3A%22SELECT%20id%20FROM%20store%22%7D HTTP/1.1\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"text":"color: red","user":"a\u0020b"}`,
		"POST / HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<item>新</item>",
		"GET /?a=red+green&b=blue%20sky HTTP/1.1\r\nCookie: pref=zh; alt=green\r\n\r\n",
		"GET /?columns=" + labelWire(testQuotedList) + " HTTP/1.1\r\nCookie: recent=" + labelWire(testLabelRecord) + "\r\n\r\n",
		"GET /?value=%3Cbutton%20onclick%3D%22paint%28color%281%29%29%22%3E HTTP/1.1\r\n\r\n",
		"GET /?src=" + strings.Repeat(".%2F", 550) + "catalog/rows&q=dir+docs HTTP/1.1\r\n\r\n",
		"GET / HTTP/1.1\r\nCookie: view=abc%20def+ghi; prefs=%7B%22n%22%3A1%7D\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<r><q>SELECT value FROM catalog</q></r>",
	} {
		f.Add([]byte(sample), uint8(i))
	}
	var ref, observed secvec.HTTPRegionWorkspace
	f.Cleanup(func() { ref.Close(); observed.Close() })
	f.Fuzz(func(t *testing.T, b []byte, choice uint8) {
		if len(b) > 32768 {
			t.Skip()
		}
		opt := secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureMode(1 + choice%4), MaxFields: int(choice >> 4), Track: ragel.SyntaxOptions{MaxTokens: int(choice), IncludeBase64: true}}
		opt.CookiePercent = choice&8 != 0
		if choice&2 != 0 {
			opt.Track.FieldAlternatives = ragel.FieldSet(choice) & ragel.AllFieldEncodings
			opt.VisitInterpretation = func(_ int, v secvec.Interpretation) {
				if !v.Track.Present || v.Complete() && (v.MapLimited || v.Track.Status.Incomplete()) {
					t.Fatal("inconsistent interpretation coverage")
				}
			}
		}
		if choice&4 == 0 {
			opt.Track.InnerLanguages = ragel.SyntaxAll
		}
		if err := observed.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		want, e1 := d.DetectInto(b, cfg, nil, &ref)
		got, e2 := d.DetectInto(b, cfg, nil, &observed)
		if (e1 == nil) != (e2 == nil) || !reflect.DeepEqual(want, got) {
			t.Fatal("observation changed detector output")
		}
		if e1 != nil {
			return
		}
		stats := observed.StructureStats()
		if stats.Scalar < 0 || stats.Retained > stats.Observed || opt.MaxFields > 0 && stats.Observed > opt.MaxFields {
			t.Fatal("observer accounting", stats)
		}
		n, matched := 0, 0
		for j := range got.Regions.Fields {
			if p, ok := observed.RegionStructure(j); ok {
				n++
				if view := p.FieldView(); view != secvec.StructureRaw && (view != secvec.StructureField || !p.Tracks[view].Present || p.FieldErrorAt >= 0 || p.Tracks[view].Status.Incomplete()) {
					t.Fatal("invalid field view")
				}
				if opt.Track.InnerLanguages != 0 {
					checkInnerProjection(t, &p)
					if p.Inner.Retained != 0 {
						matched++
					}
				} else if p.Inner != (secvec.InnerProjection{}) {
					t.Fatal("stale child")
				}
			}
		}
		_, a := observed.InnerSummary()
		if matched != a.Retained || a.Matched < a.Retained || a.WithRegions < a.Matched || a.Observed < a.WithRegions || a.Limited > a.Observed ||
			opt.Track.InnerLanguages != 0 && a.Observed != stats.Observed {
			t.Fatal("child slot reuse", a, matched)
		}
		if n != stats.Retained {
			t.Fatal("observer slot reuse", n, stats)
		}
	})
}

func BenchmarkStructureObservation(b *testing.B) {
	for _, mode := range []secvec.HTTPStructureMode{secvec.HTTPStructureOff, secvec.HTTPStructureContainer, secvec.HTTPStructureAdaptive, secvec.HTTPStructureSelected, secvec.HTTPStructureAll} {
		b.Run(fmt.Sprint(mode), func(b *testing.B) {
			d, err := secvec.DefaultHTTPDetector()
			if err != nil {
				b.Fatal(err)
			}
			cfg, err := secvec.DefaultHTTPScreenConfig()
			if err != nil {
				b.Fatal(err)
			}
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			if err = w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: mode}); err != nil {
				b.Fatal(err)
			}
			raw := []byte("POST /api/search HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"text":"select price from products","names":["a\u0020b","<p>text</p>"],"page":1}`)
			if _, err = d.DetectInto(raw, cfg, nil, &w); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err = d.DetectInto(raw, cfg, nil, &w); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
