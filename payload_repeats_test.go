package secvec

import (
	"bytes"
	"reflect"
	"testing"
)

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
