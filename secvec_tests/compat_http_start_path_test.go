package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Ordinary borrowed requests. Keep allocation, string conversion and plan
// construction outside the timed region.
type startPathSample struct {
	wire, path []byte
	text       string
}

func startPathSamples() []startPathSample {
	var samples []startPathSample
	for _, x := range []struct{ path, query string }{
		{"/", ""},
		{"/catalog/books/blue", "?page=2"},
		{"/images/icons/logo.png", ""},
		{"/api/v1/items/42", "?view=summary&lang=en"},
		{"/files/guide/page.html", ""},
		{"/documentation/en/topics/overview", "?display=compact"},
		{"/news/today", ""},
		{"/store/fruit/apples", "?size=small"},
	} {
		text := "GET " + x.path + x.query + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
		wire := []byte(text)
		samples = append(samples, startPathSample{wire, wire[4 : 4+len(x.path)], text})
	}
	return samples
}

func BenchmarkHTTPPathStages(b *testing.B) {
	samples := startPathSamples()
	schema := ragel.PathSchema{UUID: true, Base64: true, Count: '+', Window: 256, Whole: vecplan.WholePathMask()}
	for _, phase := range []string{"Shape", "Words", "Rules"} {
		switch phase {
		case "Words":
			schema.Segment.Words = vecplan.SegmentSchema().Words
		case "Rules":
			schema.Segment = vecplan.SegmentSchema()
		}
		p, err := ragel.CompilePathSchema(schema)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(phase, func(b *testing.B) {
			var r ragel.PathReader
			var v ragel.PathSegment
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				raw := samples[i%len(samples)].path
				_ = r.Reset(p, 0)
				for {
					n, ok, err := r.Next(raw, true, &v)
					if err != nil {
						b.Fatal(err)
					}
					if !ok || !v.More {
						break
					}
					raw = raw[n:]
				}
			}
		})
	}
}
