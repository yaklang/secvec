package secvec

import (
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
			spec := jsonBodyPlan(&mode, jsonSingle)
			b.Run("Cursor", func(b *testing.B) {
				var cur ragel.JSONCursor
				var e ragel.JSONEvent
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					spec.plan.ReadInto(raw, 0, &cur)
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
					_ = r.Reset(spec.plan, 0)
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
					cur := spec.Read(raw, 0)
					cur.ProbeContainers = true
					for cur.Next(&e) {
					}
				}
			})
			b.Run("Leaves", func(b *testing.B) {
				var budget httpRegionBudget
				var views httpParamViews
				var sketch httpTokenSketch
				pb := httpParamBatch{views: &views, regions: &budget}
				b.ReportAllocs()
				// Warm the same reusable field slots as the production call.
				for i := -1; i < b.N; i++ {
					if i == 0 {
						b.ResetTimer()
					}
					budget = mode
					views.fields = views.fields[:0]
					pb.slots, pb.identifiers = pb.slots[:0], pb.identifiers[:0]
					pb.init()
					scanJSONLeaves2x(raw, raw, tc.text, &pb, &sketch, math.MaxInt, jsonSingle)
				}
				if len(pb.slots) == 0 || pb.stats.Issues&HTTPJSONFraming != 0 {
					b.Fatal("lost leaves")
				}
			})
		})
	}
}
