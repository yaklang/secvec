package secvec

import (
	"bytes"
	"github.com/yaklang/secvec/plans"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// All inputs are synthetic. The larger array exceeds the bounded object
// projection and the small objects exercise the additional field consumer.
func requestJSONExamples() []struct{ name, text string } {
	return []struct{ name, text string }{
		{"Tiny", `{"id":1,"name":"Tea"}`},
		{"Fields", `{"productName":"Green tea","category":"Beverages","warehouse":"North","quantity":24,"available":true,"currency":"CNY","price":32.5,"color":"green","size":"small","label":"Summer collection"}`},
		{"Array", "[" + strings.Repeat(`"A plain string with a few words",`, 17) + `"last"]`},
		{"Nested", `{"catalog":{"items":[{"id":12,"name":"Oolong","tags":["tea","fresh"]},{"id":13,"name":"Rice","tags":["grain","local"]}],"meta":{"count":2,"next":null}},"active":true}`},
		{"Escaped", `{"ti\u0074le":"Tea\u0020house","caption":"a \"quote\" and a newline\nhere","icon":"\ud83c\udf75","path":"one\\two"}`},
		{"UTF8", `{"展示名称":"春季绿茶","颜色":["新绿","茶色","浅黄色"],"备注":"热水冲泡后静置三分钟","价格":26}`},
	}
}

func BenchmarkJSONRequest(b *testing.B) {
	for _, tc := range requestJSONExamples() {
		raw := []byte(tc.text)
		b.Run(tc.name, func(b *testing.B) {
			mode := httpRegionBudget{screen: true, jsonRoot: true, decodeBytes: 8192}
			spec := plans.JSONRecords(plans.JSONSingle, false, false)
			b.Run("Cursor", func(b *testing.B) {
				var cur ragel.JSONCursor
				var e ragel.JSONEvent
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					spec.ReadInto(raw, 0, &cur)
					for cur.Next(&e) {
					}
				}
				if !cur.Summary().Complete {
					b.Fatal("incomplete")
				}
			})
			b.Run("Chunks7", func(b *testing.B) {
				var r ragel.JSONContainerReader
				var e ragel.JSONEvent
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					_ = r.Reset(spec, 0)
					pos := 0
					for pos < len(raw) {
						end := min(pos+7, len(raw))
						for {
							n, ok, err := r.Next(raw[pos:end], end == len(raw), &e)
							if err != nil {
								b.Fatal(err)
							}
							pos += n
							if !ok {
								break
							}
						}
					}
				}
				if !r.Summary().Complete {
					b.Fatal("incomplete")
				}
			})
			b.Run("Wire", func(b *testing.B) {
				var e ragel.JSONEvent
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					var cur documentFactCheck
					cur.open(raw, 0)
					cur.ProbeContainers = true
					for cur.next(&e) {
					}
				}
			})
			b.Run("Leaves", func(b *testing.B) {
				var budget httpRegionBudget
				var views httpParamViews

				pb := httpParamBatch{views: &views, regions: &budget}
				b.ReportAllocs()
				// Warm the same reusable field slots as the production call.
				for i := -1; i < b.N; i++ {
					if i == 0 {
						b.ResetTimer()
					}
					budget = mode
					views.fields = views.fields[:0]
					pb.slots, pb.rawSlices = pb.slots[:0], pb.rawSlices[:0]
					pb.init()
					collectDocumentEvents(raw, &pb, plans.JSONSingle, math.MaxInt)
				}
				if len(pb.slots) == 0 || pb.stats.Issues&HTTPJSONFraming != 0 {
					b.Fatal("lost leaves")
				}
			})
		})
	}
}

// The optional reducer belongs to one document, even when a previous
// cursor was abandoned at a prefix. Compare with a fresh grammar and
// an unfiltered member view, including raw bounds and closing facts.
func TestJSONWireReadIntoIsolation(t *testing.T) {
	var cur documentFactCheck

	cur.open([]byte(`{"label":"[blue]"}`), 3)
	cur.ProbeContainers = true
	var e ragel.JSONEvent
	for cur.next(&e) && e.Kind != ragel.JSONPrefix {
	}
	if e.Kind != ragel.JSONPrefix {
		t.Fatal("expected pending prefix")
	}
	for _, tc := range []struct {
		raw     string
		bounded bool
	}{
		{`["blue","green"]`, false},
		{` {"lab\u0065l":"line\u2028end","rate":2.5e-2} `, true},
		{`{"item":["blue"}`, true},
		{`{"title":"` + strings.Repeat("x", 520) + `"}`, false},
		{strings.Repeat(" ", 520) + `{"label":"blue"}`, true},
		{`{"label":"unfinished`, true},
		{`{}`, false},
		{`{"名称":"茶","n":3,"ok":true}`, true},
	} {
		raw := []byte(tc.raw)
		cur.open(raw, 17)
		if cur.ProbeContainers || cur.ProbeNext || (cur.field.to > cur.field.from) != tc.bounded {
			t.Fatalf("residual state for %q", raw)
		}
		p := plans.JSONRecords(plans.JSONSingle, false, false)
		var ref jsonFieldReducer
		if tc.bounded {
			p = plans.JSONRecords(plans.JSONSingle, false, true)
			ref = jsonFieldProjection(raw, trimScalar(raw), true, true, true)
			ref.members.MarkedTextOnly = false
		}
		want := p.Read(raw, 17)
		var v ragel.JSONEvent
		for want.Next(&v) {
			if !cur.next(&e) || e != v {
				t.Fatalf("%q got %+v want %+v", raw, e, v)
			}
			if tc.bounded {
				ref.observe(&want, v)
			}
			if e.Kind == ragel.JSONKey || e.Kind == ragel.JSONStringValue {
				if cur.Text() != want.Text() || cur.TextMarks() != want.TextMarks() ||
					cur.KeyView() != want.KeyView() || cur.Spelling() != want.Spelling() ||
					!bytes.Equal(cur.Decoded(), want.Decoded()) {
					t.Fatalf("%q different spelling at %+v", raw, e)
				}
			}
		}
		if cur.next(&e) || cur.Summary() != want.Summary() ||
			cur.observation() != ref.finish(want.CloseMismatch()) {
			t.Fatalf("different final projection for %q", raw)
		}
	}
}
