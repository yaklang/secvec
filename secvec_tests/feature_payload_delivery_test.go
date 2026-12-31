package secvec_tests

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestPhysicalPayloadIntervalsAndWinner(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.PayloadWorker
	defer w.Close()
	// All the surrounding paragraphs are identical. Delivery is still per
	// occurrence. The local witness lies outside the model's sampled bands.
	prefix := bytes.Repeat([]byte("Photos from our trip to the coast.\n\n"), 2500)
	logical := []byte("item=../../../../etc/passwd")
	suffix := bytes.Repeat([]byte("\n\nThe image gallery is available."), 1700)
	clean := []byte("image_001.png")
	for _, b := range [][]byte{clean, bytes.Join([][]byte{prefix, logical, suffix}, nil), clean} {
		saved := bytes.Clone(b)
		spans := secvec.SplitSegments(b, 0)
		var count int
		got, err := m.DetectPayloadWithStructure(b, ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Sequence: true}, func(x secvec.PayloadStructure) {
			if count >= len(spans) || x.Offset != spans[count].Start || x.Offset+x.Length != spans[count].End {
				t.Fatalf("unmapped interval %d at %d+%d", count, x.Offset, x.Length)
			}
			count++
		})
		if err != nil || count != len(spans) || count != got.Segments || got.Incomplete || got.ScannedBytes != len(b) || !bytes.Equal(b, saved) {
			t.Fatalf("coverage mismatch intervals=%d delivered=%d selected=%d incomplete=%v err=%v", len(spans), count, got.Segments, got.Incomplete, err)
		}
		want, err := w.Detect(m, b)
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatal("observer, pooled and worker decisions differ", err)
		}
		if len(b) == len(clean) {
			if got.Alert || got.Review || got.Evidence.Localized {
				t.Fatal("stale evidence")
			}
			continue
		}
		e := got.Evidence
		if !got.Alert || got.Family != secvec.ClassPathTraversal || !e.Localized || e.Index < 1 || e.Index >= len(spans) ||
			e.ByteStart < spans[e.Index].Start || e.ByteEnd > spans[e.Index].End || e.ByteStart < len(prefix) || e.ByteEnd > len(prefix)+len(logical) ||
			e.ByteStart >= e.ByteEnd || !bytes.Contains(b[e.ByteStart:e.ByteEnd], []byte("etc/passwd")) {
			t.Fatalf("missing physical witness %+v", e)
		}
	}
}
