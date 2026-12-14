package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"reflect"
	"testing"
)

func TestContentRevisions(t *testing.T) {
	v, err := EmbedContent([]byte("Read the section on configuration for more information."))
	if err != nil {
		t.Fatal(err)
	}
	current, err := v.Scores()
	if err != nil {
		t.Fatal(err)
	}
	for i, revision := range []ContentRevision{ContentV1, ContentV2} {
		name := []string{"assets/content.svc", "assets/content_v2.svc"}[i]
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		m, err := decodeContent(b)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.ScoresAt(revision)
		if err != nil || got != m.scores(&v) || (revision == DefaultContentRevision) != (got == current) {
			t.Fatalf("revision %d: %v", revision, err)
		}
	}
	if _, err := v.ScoresAt(0); err == nil {
		t.Fatal("accepted unknown revision")
	}
	old, err := os.ReadFile("assets/payload_context.svhf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeHTTPForest(old, "SVPCX001", payloadContextDim, payloadContextDim); err != nil {
		t.Fatal(err)
	}
	model, err := payloadContextModel()
	if err != nil || model == nil || bytes.Equal(old, payloadContextBytes) {
		t.Fatal("invalid context revision", err)
	}
}

func TestContentModelIntegrity(t *testing.T) {
	model, err := defaultContent()
	if err != nil {
		t.Fatal(err)
	}
	invalid := func(b []byte) {
		t.Helper()
		if _, err := decodeContent(b); err == nil {
			t.Fatal("accepted damaged model")
		}
	}
	invalid(nil)
	b := bytes.Clone(contentWeights)
	b[64] ^= 1
	invalid(b)
	for _, at := range []int{16, 16 + len(compactContent), len(b) - 36} {
		b = bytes.Clone(contentWeights)
		binary.LittleEndian.PutUint32(b[at:], 0x7fc00000)
		sum := sha256.Sum256(b[:len(b)-32])
		copy(b[len(b)-32:], sum[:])
		invalid(b)
	}
	var x ContentVector
	for _, f := range []float32{0, float32(math.NaN()), 2, -.025} {
		x[0] = f
		if _, err := x.Scores(); err == nil {
			t.Fatal("invalid vector")
		}
	}
	for j := range x {
		x[j] = float32(j+1) / 128
	}
	got, err := x.Scores()
	if err != nil {
		t.Fatal(err)
	}
	for j, a := range got {
		if model.active>>j&1 == 0 {
			if a != 0 {
				t.Fatal("untrained head")
			}
			continue
		}
		z := float64(model.bias[j])
		for i, d := range compactContent {
			w := &model.weights[i]
			v := float64(x[d])
			z += v*float64(w[0][j]) + v/(v+.025)*float64(w[1][j]) + float64(w[2][j])
		}
		if math.Abs(float64(a)-sigmoid64(z)) > 1e-4 {
			t.Fatalf("head %v differs from dense reference", ContentClass(j))
		}
	}
}

func TestPayloadContentCoverage(t *testing.T) {
	m, err := DefaultPayloadModel()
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
		for _, mode := range []ContentMode{ContentCompact, ContentDetailed} {
			segments, offset := 0, 0
			got, err := m.DetectPayloadWithContent(raw, mode, func(start int, p ContentProfile) {
				if start != offset || p.Mode != mode || p.Bytes <= 0 || p.Vector[0] == 0 {
					t.Fatal("non-contiguous content")
				}
				if _, err := p.Vector.Scores(); err != nil {
					t.Fatal(err)
				}
				if raw[0] == 0 && p.Shape&ShapeOpaque == 0 {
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

func BenchmarkContentModel(b *testing.B) {
	v, err := EmbedContent([]byte("SELECT name FROM books WHERE id = 1"))
	if err != nil {
		b.Fatal(err)
	}
	m, err := defaultContent()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if m.scores(&v)[ContentSQL] < 0 {
			b.Fatal("negative score")
		}
	}
}
