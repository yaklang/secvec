//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/secvec"
	"reflect"
	"testing"
)

func TestPayloadContentCoverage(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		[]byte("SELECT name FROM books WHERE id = 1"),
		bytes.Repeat([]byte("## Guide\n\n这里是一段技术文档。\n\n"), 4096),
		bytes.Repeat([]byte{0, 0x85, 0xfe}, 6000), nil,
	} {
		want, err := m.DetectPayload(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
			segments, offset := 0, 0
			got, err := m.DetectPayloadWithContent(raw, mode, func(start int, p secvec.ContentProfile) {
				if start != offset || p.Mode != mode || p.Bytes <= 0 || p.Vector[0] == 0 {
					t.Fatal("non-contiguous content")
				}
				if _, err := p.Vector.Scores(); err != nil {
					t.Fatal(err)
				}
				if raw[0] == 0 && p.Shape&secvec.ShapeOpaque == 0 {
					t.Fatal("missing opaque flag")
				}
				offset += p.Bytes
				segments++
			})
			if err != nil || !reflect.DeepEqual(got, want) || offset != len(raw) || segments != got.Segments {
				t.Fatalf("payload mismatch %v, %d/%d, %d/%d", err, offset, len(raw), segments, got.Segments)
			}
		}
	}
}
