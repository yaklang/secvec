package secvec

import (
	"bytes"
	"reflect"
	"testing"
	"unsafe"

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
				path := s.path
				if phase == "Normalize" {
					if err := prefix.Reset(plans.RequestPath()); err != nil {
						b.Fatal(err)
					}
				} else {
					line, _ := head.SplitStartPath(plans.RequestHead(), s.wire, &start, plans.RequestPath(), &prefix)
					path = line[start.PathStart:start.PathEnd]
				}
				var layout HTTPRouteProjection
				var item ragel.PathSegment
				for {
					valid, err := prefix.Next(path, &item)
					if err != nil {
						b.Fatal(err)
					}
					if valid {
						layout.Commit(item, len(path), true)
					}
					if !valid || !item.More {
						break
					}
				}
				if prefix.Facts().Bytes != len(path) {
					b.Fatal("missing request path")
				}
				if !layout.Complete(prefix.Facts(), len(path)) {
					b.Fatal("unobserved path layout")
				}
			}
		})
	}
}

func argumentPathCases() []startPathSample {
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
	return samples
}

func TestArgumentContractPathEvents(t *testing.T) {
	var prefix ragel.PathBatch
	for _, s := range argumentPathCases() {
		var head plans.Head
		var row plans.StartLine
		line, _ := head.SplitStartPath(plans.RequestHead(), s.wire, &row, plans.RequestPath(), &prefix)
		raw := line[row.PathStart:row.PathEnd]
		got := argumentContractPath(t, raw, &prefix)
		want := argumentContractPath(t, raw, nil)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("path event mismatch at width %d", len(raw))
		}
		for _, item := range got.segments {
			seg := raw[item.Start:item.End]
			if item.Count != bytes.Count(seg, []byte("+")) || bytes.ContainsRune(seg, '/') || item.First != seg[0] || item.Last != seg[len(seg)-1] {
				t.Fatalf("segment boundaries %+v", item)
			}
		}
	}
}

func TestHTTPStartPathParity(t *testing.T) {
	var prefix ragel.PathBatch
	samples := argumentPathCases()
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
			shared := argumentContractPath(t, raw, &prefix)
			direct := argumentContractPath(t, raw, nil)
			if !reflect.DeepEqual(shared, direct) {
				t.Fatalf("row/path distinction %q", s.text)
			}

			// Match the row subscriber against the complete request's
			// endpoint, physical slots, original addresses and budget.
			var split FieldSession
			if err := split.ResetHTTP(plans.FlowRequest, 0, func(FieldResult) {}); err != nil {
				t.Fatal(err)
			}
			cut := x.PathStart + len(raw)/2
			for i, chunk := range [][]byte{s.wire[:cut], s.wire[cut:]} {
				if n, err := split.Feed(chunk, i == 1); err != nil || n != len(chunk) {
					t.Fatal(n, err)
				}
			}
			got, fd := argumentContractRequest(t, s.wire, screen)
			endpoint, projection, names, spans := argumentExpectedRoute(t, x, raw, shared, screen)
			depth, dynamic, facts := projection.Depth, projection.Dynamic, shared.facts
			field, leaf, used := projection.LeafField, projection.LeafWidth, projection.FieldBytes
			coverage := split.Coverage()
			ok := projection.Complete(facts, len(raw)) && coverage.Done && coverage.WireBytes == len(s.wire)
			if !ok || facts != direct.facts || facts != got.batch.wireIntegrity.path.facts || endpoint != fd.EndpointTemplate ||
				fd.Vec2x[Dim2xHTTPPathDepth] != float32(min(depth, 8))/8 ||
				fd.Vec2x[Dim2xHTTPPathDynRatio] != float32(dynamic)/float32(max(depth, 1)) {
				t.Fatalf("%q endpoint=%q depth=%d dynamic=%d fields=%d known=%t", s.text, endpoint, depth, dynamic, len(spans), ok)
			}
			if screen && (got.batch.regions.pathField != field || got.batch.regions.pathLeaf != leaf || got.batch.regions.used != used) {
				t.Fatalf("%q accounting changed", s.text)
			}
			if len(names) != len(spans) || len(fd.Params) != len(got.batch.slots) {
				t.Fatal("path field alignment")
			}
			j := 0
			for i, slot := range fd.Params {
				if slot.Location != LocPath {
					continue
				}
				if j >= len(names) || names[j] != slot.Name {
					t.Fatalf("%q slot %d identity", s.text, j)
				}
				span := spans[j]
				if span.Start < x.PathStart || span.End > x.PathEnd || span.End < span.Start {
					t.Fatalf("%q span %+v", s.text, span)
				}
				want := s.wire[span.Start:span.End]
				v := unsafe.Slice(unsafe.StringData(slot.Value), len(slot.Value))
				if slot.Value != string(want) || !bytes.Equal(v, want) || len(v) > 0 && &v[0] != &want[0] {
					t.Fatalf("%q slot %d lost source", s.text, i)
				}
				j++
			}
			if j != len(names) {
				t.Fatalf("path slots %d want %d", j, len(names))
			}
		}
	}
}
