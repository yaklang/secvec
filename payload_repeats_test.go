package secvec

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// An observer forces the per-segment path, including projection and scoring.
// The decision, witnesses and byte accounting must all agree.
func checkDocumentPredictions(t *testing.T, m *Model, raw []byte) {
	t.Helper()
	var offsets []int
	want, err := m.detectPayload(raw, ContentOff, func(offset int, _ ContentProfile) {
		offsets = append(offsets, offset)
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.DetectPayload(raw)
	if err != nil || !reflect.DeepEqual(got, want) || got.Segments != len(offsets) || got.ScannedBytes != len(raw) {
		t.Fatalf("%d bytes, %d visits: %v\nfast %+v\nobserved %+v", len(raw), len(offsets), err, got, want)
	}
}

func TestDocumentPredictions(t *testing.T) {
	const a = "A note about the catalog.\n\n~~~go\nprint(\"hello\")\n~~~\n\n"
	const b = "<pre>same%20text</pre>\n\n<code>same%20text</code>\n"
	for _, load := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range []string{
			strings.Repeat(a, 32),
			strings.Repeat(b+a, 8) + strings.Repeat(b, 10),
			strings.Repeat(a+"same%20text\n\n", 14) + "~~~\nunclosed\n",
			strings.Repeat(a, 4) + strings.Repeat("x", summaryDecodeBytes+30) + strings.Repeat(b, 4),
			strings.Repeat(a+"<img onerror='sample()'>\n\n", 10),
			strings.Repeat(a, 14) + strings.ReplaceAll(a, "hello", "world") + strings.Repeat(a, 2),
		} {
			checkDocumentPredictions(t, m, []byte(doc))
		}
	}
}

func TestDocumentPredictionContext(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("Notes\n\n~~~go\nprint(3)\n~~~\n\n"), 10)
	s, ref := newPayloadStream(raw), newPayloadStream(raw)
	defer s.close()
	defer ref.close()
	var cache segmentPredictions
	hits := 0
	for ref.next() {
		part, initial, ok := s.scanSegment()
		if !ok {
			t.Fatalf("missing segment at %d: %v", s.offset, s.err)
		}
		before := cache.next
		got := cache.predict(m, &s, part, initial)
		if before == cache.next {
			hits++
		}
		want := m.predictWithPayload(ref.vector[:], ref.bytes, false, true)
		if !reflect.DeepEqual(got, want) || s.sum != ref.sum || !identicalVector(&s.vector, &ref.vector) || s.ctx != ref.ctx {
			t.Fatalf("mismatch at %+v (context %d)", part, initial)
		}
	}
	if ref.err != nil || s.offset != len(raw) || hits == 0 {
		t.Fatalf("scan %d/%d, %d hits: %v", s.offset, len(raw), hits, ref.err)
	}
}

func TestDocumentPredictionObservers(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("Notes\n\n~~~go\nprint(3)\n~~~\n\n"), 16)
	custom := *m
	counter := &countingProjection{q: m.lexical}
	custom.lexical = counter
	got, err := custom.DetectPayload(raw)
	if err != nil || got.Segments < 4 || counter.calls != got.Segments {
		t.Fatalf("segments=%d, projections=%d: %v", got.Segments, counter.calls, err)
	}
	n, total := 0, 0
	observed, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxAll}, func(p PayloadStructure) {
		if p.Offset != total {
			t.Fatalf("visit starts at %d, expected %d", p.Offset, total)
		}
		n++
		total += p.Length
	})
	if err != nil || n != got.Segments || total != len(raw) || observed.Segments != n {
		t.Fatalf("%d visits, %d bytes: %v", n, total, err)
	}
}

func FuzzDocumentPredictions(f *testing.F) {
	m, err := DefaultPayloadModel()
	if err != nil {
		f.Fatal(err)
	}
	for _, x := range []string{"", "abc", "~~~\n", "<code>x</code>", "foo%26bar", "\x00\xfe", strings.Repeat("x", 96)} {
		f.Add(x, "body")
	}
	f.Fuzz(func(t *testing.T, x, y string) {
		if len(x)+len(y) > 512 {
			t.Skip()
		}
		raw := strings.Repeat(x+"\n\n~~~\n"+y+"\n~~~\n\n", 5) + y + "\n\n~~~\n" + x + "\n~~~"
		checkDocumentPredictions(t, m, []byte(raw))
	})
}
