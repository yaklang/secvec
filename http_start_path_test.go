package secvec

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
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
	for _, phase := range []string{"Normalize", "Split", "SharedSplit", "Together"} {
		b.Run(phase, func(b *testing.B) {
			pb := httpParamBatch{regions: &httpRegionBudget{screen: true}}
			pb.init()
			buf := make([]byte, 0, 128)
			var head ragel.HTTPHead
			var start ragel.StartLine
			var prefix ragel.PathPrefix
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s := &samples[i%len(samples)]
				if phase == "Split" {
					head.SplitStart(httpplan.Request(), s.wire, &start)
					continue
				}
				if phase == "SharedSplit" {
					head.SplitStartPath(httpplan.Request(), s.wire, &start, pathFields, &prefix)
					continue
				}
				pb.slots, pb.rawSlices = pb.slots[:0], pb.rawSlices[:0]
				pb.regions.used = 0
				if phase == "Normalize" {
					normalizePathInto(s.path, s.wire, s.text, buf, &pb)
					continue
				}
				line, _ := head.SplitStartPath(httpplan.Request(), s.wire, &start, pathFields, &prefix)
				normalizePathPrefix(line[start.PathStart:start.PathEnd], s.wire, s.text, buf, &pb, &prefix)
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

func TestHTTPStartPathParity(t *testing.T) {
	var prefix ragel.PathPrefix
	samples := startPathSamples()
	for _, text := range []string{
		"HEAD https://example.test/guide/book?lang=fr HTTP/1.1\r\n",
		"GET //files//tmp/notes.txt HTTP/1.0\n",
		"GET /folder/50/12/green/leaf/300/400?page=1 HTTP/1.1\r\n",
		"GET /green apple/notes HTTP/1.1\r\n", "GET /books/one%20two HTTP/1.1\n",
		"GET /Library/蓝色/Photos/ HTTP/1.1\r\n", "GET /item/42", "GET /?category=fruit HTTP/1.1\r\n",
	} {
		samples = append(samples, startPathSample{wire: []byte(text), text: text})
	}
	for _, screen := range []bool{false, true} {
		for _, s := range samples {
			var a, b ragel.HTTPHead
			var x, y ragel.StartLine
			line, rest := a.SplitStartPath(httpplan.Request(), s.wire, &x, pathFields, &prefix)
			other, tail := b.SplitStart(httpplan.Request(), s.wire, &y)
			if x != y || !reflect.DeepEqual(a, b) || !bytes.Equal(line, other) || !bytes.Equal(rest, tail) || (rest == nil) != (tail == nil) {
				t.Fatalf("%q: %+v %+v", s.text, x, y)
			}
			raw := line[x.PathStart:x.PathEnd]
			if s.path != nil && (prefix.Facts().Bytes != len(s.path) || !bytes.Equal(raw, s.path)) {
				t.Fatalf("%q projected %d bytes", s.text, prefix.Facts().Bytes)
			}
			var got, want httpParamBatch
			if screen {
				got.regions = &httpRegionBudget{screen: true}
				want.regions = &httpRegionBudget{screen: true}
			}
			got.init()
			want.init()
			dst, d, n := normalizePathPrefix(raw, s.wire, s.text, []byte("GET "), &got, &prefix)
			ref, rd, rn := normalizePathInto(raw, s.wire, s.text, []byte("GET "), &want)
			if !bytes.Equal(dst, ref) || d != rd || n != rn || got.wireIntegrity.path != want.wireIntegrity.path || !reflect.DeepEqual(got.slots, want.slots) || !reflect.DeepEqual(got.rawSlices, want.rawSlices) {
				t.Fatalf("%q got %q %d %d, want %q %d %d", s.text, dst, d, n, ref, rd, rn)
			}
			if screen && (got.regions.pathField != want.regions.pathField || got.regions.pathLeaf != want.regions.pathLeaf || got.regions.used != want.regions.used) {
				t.Fatalf("%q accounting changed", s.text)
			}
			for i, v := range got.rawSlices {
				if len(v) > 0 && &v[0] != &want.rawSlices[i][0] {
					t.Fatalf("%q slot %d lost source", s.text, i)
				}
			}
		}
	}
}
