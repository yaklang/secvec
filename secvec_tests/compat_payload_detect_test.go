package secvec_tests

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestDetectPayloadAccounting(t *testing.T) {
	for _, m := range []*secvec.Model{nil, {}, {Space: secvec.SpacePayload}} {
		if _, err := m.DetectPayload([]byte("hi")); err == nil {
			t.Fatal("accepted invalid model")
		}
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		nil, []byte("value\x00\xfe\xff"), bytes.Repeat([]byte{0xff}, 18000),
		bytes.Repeat([]byte("xy"), 80000),
		bytes.Repeat([]byte("多语言 🏠\n\n"), 11000),
		[]byte(strings.Repeat("~~~\nlookup(a, b)\n~~~\n\n", 256)),
	} {
		saved := bytes.Clone(input)
		first, err := m.DetectPayload(input)
		if err != nil {
			t.Fatal(err)
		}
		if first.Incomplete != (len(input) == 0) || first.ScannedBytes != len(input) || first.Review && first.Alert || first.Incomplete && !first.Review {
			t.Fatalf("invalid disposition for %d input bytes", len(input))
		}
		e := first.Evidence
		if len(input) > 0 && (first.Segments <= 0 || e.Index < 0 || e.Index >= first.Segments || e.ByteStart < 0 || e.ByteEnd <= e.ByteStart || e.ByteEnd > len(input)) {
			t.Fatalf("invalid evidence for %d input bytes: %+v", len(input), e)
		}
		second, err := m.DetectPayload(input)
		if err != nil || !reflect.DeepEqual(first, second) || !bytes.Equal(input, saved) {
			t.Fatalf("unstable detection for %d bytes: %v", len(input), err)
		}
	}
}

func TestQuotedBracketEventTagWitness(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, atk := range []string{
		`<x 1=">" onxxx=1`,
		`<z k='>' onpointermove=1>`,
		`<img alt="a > b" onerror="alert(1)">`,
	} {
		got, err := m.DetectPayload([]byte(atk))
		if err != nil || !got.Alert || got.Review || got.Family != secvec.ClassXSS || !got.Evidence.Localized ||
			got.Evidence.ByteStart < 0 || got.Evidence.ByteStart >= got.Evidence.ByteEnd || got.Evidence.ByteEnd > len(atk) {
			t.Fatalf("expected localized XSS alert for %q, got %+v err=%v", atk, got, err)
		}
	}
	for _, benign := range []string{
		`<div title="a > b" class="card">Hello</div>`,
		`<p data-on="1" title="a>b">text</p>`,
		`<button one="1" title=">">ok</button>`,
		`<span title=">">onxxx=1</span>`,
	} {
		got, err := m.DetectPayload([]byte(benign))
		if err != nil || got.Alert || got.Review {
			t.Fatalf("expected benign pass for %q, got %+v err=%v", benign, got, err)
		}
	}
}

func FuzzDetectPayloadAccounting(f *testing.F) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{"", "abc", "\x00\xff", "a%00%20", "~~~\nhi\n~~~", "<pre>hi</pre>", strings.Repeat("hello\n\n", 350)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<17 {
			t.Skip()
		}
		r, err := m.DetectPayload(b)
		if err != nil || r.Alert && r.Review || r.ScannedBytes != len(b) || r.Incomplete != (len(b) == 0) {
			t.Fatalf("invalid detection, len=%d: %v", len(b), err)
		}
		e := r.Evidence
		if len(b) > 0 && (e.ByteStart < 0 || e.ByteStart >= e.ByteEnd || e.ByteEnd > len(b) || e.Index < 0 || e.Index >= r.Segments || r.Risk < 0 || r.Risk > 1) {
			t.Fatalf("invalid segment in %d bytes: %+v", len(b), e)
		}
	})
}

func BenchmarkDetectPayload(b *testing.B) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name, record string
		length       int
	}{
		{"identifier", "product_2026_public", 0},
		{"json", `{"language":"de-DE","query":"how to format a date","facets":["books","games"]}`, 0},
		{"template", `<h1>{{translate "catalog.title"}}</h1>`, 0},
		{"article", "## Rendering a catalog\n\nExample output and references to the public API.\n\n", 1 << 16},
		{"binary", "\xfe\xfd\x01\x00\x00\xf5\xe4\x03", 1 << 16},
	} {
		raw := []byte(tc.record)
		if tc.length > 0 {
			raw = bytes.Repeat(raw, 1+(tc.length-1)/len(raw))[:tc.length]
		}
		b.Run(tc.name, func(b *testing.B) {
			warm, err := m.DetectPayload(raw)
			if err != nil || warm.Incomplete || warm.ScannedBytes != len(raw) {
				b.Fatalf("partial scan: %v", err)
			}
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := m.DetectPayload(raw)
				if err != nil || r.Incomplete || r.ScannedBytes != len(raw) {
					b.Fatal("invalid result")
				}
			}
		})
	}
}
