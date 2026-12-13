package secvec

import (
	"bytes"
	"math"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestStructuralVectorCompatibility(t *testing.T) {
	names := StructuralFeatureNames()
	if StructuralVersion != "secvec.structure.v1" || len(names) != len(StructuralVector{}) {
		t.Fatal("version or dimensions")
	}
	used := map[string]bool{}
	for i, k := range names {
		if k == "" || used[k] {
			t.Fatal("invalid coordinate", i, k)
		}
		used[k] = true
	}
	names[0] = ""
	if StructuralFeatureNames()[0] != "sql" {
		t.Fatal("mutable feature schema")
	}
	for _, get := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := get()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{nil, []byte("x"), []byte("select x.name from items x where price>30"), []byte("a\x00\xfe"), []byte("a%20b"), bytes.Repeat([]byte("Notes:\n☁\n~~~\nkey(value)\n~~~\n\n"), 1500)} {
			b := bytes.Clone(raw)
			want, err := m.DetectPayload(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int{0, 1} {
				n, total := 0, 0
				actual, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxAll, MaxBytes: limit, IncludeBase64: true}, func(slot PayloadStructure) {
					p := &slot.Structure
					track := p.Tracks[StructureRaw]
					if slot.Offset != total || slot.Length <= 0 || !track.Present || track.Bytes != uint64(slot.Length) || int(track.Processed) > slot.Length || !p.Tracks[p.Primary].Present {
						t.Fatalf("bad interval at %d: got %d %d %+v", total, slot.Offset, slot.Length, track)
					}
					if limit > 0 && slot.Length > limit && !p.Limited() {
						t.Fatal("unreported observer limit")
					}
					for j, x := range p.Vector {
						if x < 0 || x > 1 || math.IsNaN(float64(x)) {
							t.Fatal("invalid coordinate", j, x)
						}
					}
					total += slot.Length
					n++
				})
				if err != nil || !reflect.DeepEqual(want, actual) || total != len(raw) || n != want.Segments || !bytes.Equal(b, raw) {
					t.Fatalf("legacy drift bytes=%d covered=%d segments=%d/%d err=%v", len(raw), total, n, want.Segments, err)
				}
				if again, err := m.DetectPayload(raw); err != nil || !reflect.DeepEqual(again, want) {
					t.Fatal("pooled state leaked after observer")
				}
			}
		}
	}
}

func TestRequestProjectionTracks(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	// Keep the whitespace changes within a header value. The two body
	// spans have different origins even when the body itself is identical.
	line := "POST /?format=new&kind=page HTTP/1.1\r\n"
	head := line + "X-Label: two%20words\r\n\r\n"
	raw := []byte(head + "{\"result\":[1,2,3]}")
	want, err := m.DetectPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	got, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxAll}, func(a PayloadStructure) {
		n++
		for _, tr := range []StructureTrack{StructureRaw, StructureNormalized} {
			q := a.Structure.Tracks[tr]
			size := len(head)
			if tr == StructureNormalized {
				size -= 2
			}
			if !q.Present || int(q.Request.LineEnd) != len(line) || int(q.Request.HeadEnd) != size || q.Request.Body.Languages&ragel.SyntaxJSON == 0 ||
				q.Languages&ragel.SyntaxJSON == 0 || q.Languages&ragel.SyntaxJavaScript != 0 || q.Alternatives&ragel.SyntaxJavaScript == 0 {
				t.Errorf("track %d: %+v", tr, q)
			}
		}
		if a.Structure.Vector[5] != 1 || a.Structure.Vector[45] == 0 {
			t.Error("body grammar omitted from projection")
		}
	})
	if err != nil || n != 1 || !reflect.DeepEqual(got, want) {
		t.Fatal("observation changed request decision", err)
	}
}
func TestPayloadStructureStages(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var slot PayloadStructure
	opts := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: ragel.FieldPercent}
	if _, err = m.DetectPayloadWithStructure([]byte("select%20name%20from%20catalog"), opts, func(x PayloadStructure) { slot = x }); err != nil {
		t.Fatal(err)
	}
	p := slot.Structure
	if p.FieldErrorAt != -1 || p.FieldChanges != 3 || p.Tracks[StructureField].Languages&ragel.SyntaxSQL == 0 || p.Primary != StructureField || p.Vector[0] != 1 || p.Vector[16] == 0 || p.Limited() {
		t.Fatalf("bad projection %+v", p)
	}
	if _, err = m.DetectPayloadWithStructure([]byte("a%2"), opts, func(x PayloadStructure) { slot = x }); err != nil || slot.Structure.FieldErrorAt != 1 || !slot.Structure.Limited() || slot.Structure.Primary == StructureField {
		t.Fatal("incomplete field layer")
	}
	for _, opt := range []ragel.SyntaxOptions{{}, {Languages: ragel.SyntaxAll, MaxDepth: 33}, {Languages: ragel.SyntaxAll, Field: 255}} {
		if r, err := m.DetectPayloadWithStructure(nil, opt, func(PayloadStructure) {}); err == nil || !r.Incomplete || !r.Review {
			t.Fatal("invalid configuration for empty input", opt)
		}
		got, err := m.DetectPayloadWithStructure([]byte("a"), opt, func(PayloadStructure) { t.Fatal("unexpected callback") })
		if err == nil || !got.Incomplete || !got.Review {
			t.Fatal("invalid configuration", opt)
		}
	}
	if r, err := m.DetectPayloadWithStructure([]byte("a"), opts, nil); err == nil || !r.Incomplete {
		t.Fatal("nil visitor")
	}
}
