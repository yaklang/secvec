package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

// An observer forces the per-segment path, including projection and scoring.
// The decision, witnesses and byte accounting must all agree.
func checkDocumentPredictions(t *testing.T, m *secvec.Model, raw []byte) {
	t.Helper()
	var offsets []int
	want, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxAll}, func(p secvec.PayloadStructure) {
		offsets = append(offsets, p.Offset)
	})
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
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range []string{
			strings.Repeat(a, 32),
			strings.Repeat(b+a, 8) + strings.Repeat(b, 10),
			strings.Repeat(a+"same%20text\n\n", 14) + "~~~\nunclosed\n",
			strings.Repeat(a, 4) + strings.Repeat("x", secvec.ContentDecodeLimit+30) + strings.Repeat(b, 4),
			strings.Repeat(a+"<img onerror='sample()'>\n\n", 10),
			strings.Repeat(a, 14) + strings.ReplaceAll(a, "hello", "world") + strings.Repeat(a, 2),
		} {
			checkDocumentPredictions(t, m, []byte(doc))
		}
	}
}

func FuzzDocumentPredictions(f *testing.F) {
	m, err := secvec.DefaultPayloadModel()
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
