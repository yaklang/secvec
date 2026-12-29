package secvec

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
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
			var head plans.Head
			var start plans.StartLine
			var prefix ragel.PathBatch
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s := &samples[i%len(samples)]
				if phase == "Split" {
					head.SplitStart(plans.RequestHead(), s.wire, &start)
					continue
				}
				if phase == "SharedSplit" {
					head.SplitStartPath(plans.RequestHead(), s.wire, &start, plans.RequestPath(), &prefix)
					continue
				}
				pb.slots, pb.rawSlices = pb.slots[:0], pb.rawSlices[:0]
				pb.regions.used = 0
				if phase == "Normalize" {
					normalizePathInto(s.path, s.wire, s.text, buf, &pb)
					continue
				}
				line, _ := head.SplitStartPath(plans.RequestHead(), s.wire, &start, plans.RequestPath(), &prefix)
				normalizePathPrefix(line[start.PathStart:start.PathEnd], s.wire, s.text, buf, &pb, &prefix)
			}
		})
	}
}

func TestHTTPStartPathParity(t *testing.T) {
	var prefix ragel.PathBatch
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
			var a, b plans.Head
			var x, y plans.StartLine
			line, rest := a.SplitStartPath(plans.RequestHead(), s.wire, &x, plans.RequestPath(), &prefix)
			other, tail := b.SplitStart(plans.RequestHead(), s.wire, &y)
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
