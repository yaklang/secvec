package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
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

func BenchmarkHTTPStartPath(b *testing.B) {
	samples := startPathSamples()
	for _, phase := range []string{"Normalize", "Split", "Together"} {
		b.Run(phase, func(b *testing.B) {
			pb := httpParamBatch{regions: &httpRegionBudget{screen: true}}
			pb.init()
			buf := make([]byte, 0, 128)
			var head ragel.HTTPHead
			var start ragel.StartLine
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s := &samples[i%len(samples)]
				raw := s.path
				if phase != "Normalize" {
					line, _ := head.SplitStart(requestHTTPPlan, s.wire, &start)
					raw = line[start.PathStart:start.PathEnd]
					if phase == "Split" {
						continue
					}
				}
				pb.slots, pb.rawSlices = pb.slots[:0], pb.rawSlices[:0]
				pb.regions.used = 0
				normalizePathInto(raw, s.wire, s.text, buf, &pb)
			}
		})
	}
}

func BenchmarkHTTPPathStages(b *testing.B) {
	samples := startPathSamples()
	schema := ragel.PathSchema{UUID: true, Base64: true, Count: '+', Window: 256, Whole: wholePathMask()}
	for _, phase := range []string{"Shape", "Words", "Rules"} {
		switch phase {
		case "Words":
			schema.Segment.Words = compileSegmentSchema().Words
		case "Rules":
			schema.Segment = compileSegmentSchema()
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
