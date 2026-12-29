package secvec_tests

import (
	"encoding/base64"
	"math"
	"net/url"
	"reflect"
	"testing"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func checkInnerProjection(t testing.TB, p *secvec.StructureProjection) {
	t.Helper()
	x := &p.Inner
	if !x.Tracks[x.Primary].Present || !p.Tracks[x.Primary].Present || x.Retained > ragel.MaxInnerEvidence || uint16(x.Retained) > x.Tracks[x.Primary].Matched {
		t.Fatal("invalid inner track", x.Primary)
	}
	for i, v := range x.Tracks {
		if v.Present != p.Tracks[i].Present || v.Matched+v.Partial > v.Regions || v.Unsupported > v.Partial || v.Languages&v.Alternatives != 0 {
			t.Fatal("inner coverage", i)
		}
	}
	for _, e := range x.Evidence[:x.Retained] {
		if e.Span.From >= e.Span.To || e.Span.To > p.Tracks[x.Primary].Processed ||
			e.RawFrom > e.RawTo || uint64(e.RawTo) > p.Tracks[secvec.StructureRaw].Bytes || e.RawFrom == e.RawTo && e.RawTo != 0 {
			t.Fatal("invalid evidence range", e)
		}
	}
	for i, v := range x.Vector {
		if v < 0 || v > 1 || math.IsNaN(float64(v)) {
			t.Fatal("invalid inner coordinate", i, v)
		}
	}
}

func TestInnerProjection(t *testing.T) {
	n := secvec.InnerFeatureNames()
	seen := make(map[string]bool)
	for _, s := range n {
		if seen[s] || s == "" {
			t.Fatal(s)
		}
		seen[s] = true
	}
	if len(n) != len(secvec.InnerVector{}) || secvec.InnerVersion != "secvec.structure.inner.v1" {
		t.Fatal("schema")
	}
	t.Logf("projection=%d inner=%d", unsafe.Sizeof(secvec.StructureProjection{}), unsafe.Sizeof(secvec.InnerProjection{}))
	const q = "SELECT item FROM inventory"
	const text = `{"name":"` + q + `"}`
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			src     string
			field   ragel.FieldEncoding
			primary secvec.StructureTrack
			gain    int
		}{
			{text, 0, secvec.StructureRaw, 0},
			{url.PathEscape(text), ragel.FieldPercent, secvec.StructureField, 28},
			{url.PathEscape(text), 0, secvec.StructureNormalized, 29},
			{base64.StdEncoding.EncodeToString([]byte(text)), 0, secvec.StructureBase64, 30},
		} {
			raw := []byte(tc.src)
			conf := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: tc.field, IncludeBase64: true}
			var with, without secvec.PayloadStructure
			want, e := m.DetectPayloadWithStructure(raw, conf, func(a secvec.PayloadStructure) { without = a })
			if e != nil || without.Structure.Inner != (secvec.InnerProjection{}) {
				t.Fatal("not disabled", e)
			}
			conf.InnerLanguages = ragel.SyntaxAll
			got, e := m.DetectPayloadWithStructure(raw, conf, func(a secvec.PayloadStructure) { with = a })
			if e != nil || !reflect.DeepEqual(got, want) || got.Segments != 1 {
				t.Fatal("legacy decision", e)
			}
			x := with.Structure.Inner
			checkInnerProjection(t, &with.Structure)
			with.Structure.Inner = secvec.InnerProjection{}
			if with != without {
				t.Fatal("changed outer embedding")
			}
			if x.Primary != tc.primary || x.Retained != 1 || x.Vector[0] != 1 || x.Vector[8] != 1 || x.Vector[tc.gain] != 1 || x.Limited() {
				t.Fatalf("track %d want %d retained %d vector %v", x.Primary, tc.primary, x.Retained, x.Vector)
			}
			a := x.Evidence[0]
			if a.RawFrom >= a.RawTo || a.Span.To-a.Span.From != uint32(len(q)) {
				t.Fatal("unmapped source", a)
			}
			b := string(raw[a.RawFrom:a.RawTo])
			switch tc.primary {
			case secvec.StructureField, secvec.StructureNormalized:
				if b != url.PathEscape(q) {
					t.Fatal("bad percent range", a)
				}
			case secvec.StructureRaw:
				if b != q {
					t.Fatal("bad raw range", a)
				}
			case secvec.StructureBase64:
				last := a.Span.To - 1
				if a.RawFrom != a.Span.From+a.Span.From/3 || a.RawTo != last+last/3+2 {
					t.Fatal("bad base64 sextet range", a)
				}
			}
		}
	}
}

func TestInnerSeparateSources(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const item = `{"name":"SELECT item FROM inventory"}`
	b := base64.StdEncoding.EncodeToString([]byte(item))
	// Use a longer independently located second candidate. At equal
	// encoded length the lexical selector keeps the first occurrence.
	other := base64.StdEncoding.EncodeToString([]byte(item + "      "))
	for _, value := range []string{b, b + "." + other} {
		var p secvec.StructureProjection
		_, err := m.DetectPayloadWithStructure([]byte(value), ragel.SyntaxOptions{Languages: ragel.SyntaxAll, InnerLanguages: ragel.SyntaxSQL, IncludeBase64: true}, func(a secvec.PayloadStructure) { p = a.Structure })
		if err != nil || p.Base64Boundary == 0 {
			t.Fatal("expected joined track", err, p.Base64Boundary)
		}
		checkInnerProjection(t, &p)
		if value == b {
			if !p.Base64Repeated || p.Inner.Retained != 1 || p.Inner.Tracks[secvec.StructureBase64].Regions != 1 ||
				p.Inner.Vector[13] != expectedStructureCount(1) {
				t.Fatal("repeated signal", p.Inner.Tracks)
			}
		} else if p.Base64Repeated || !p.Inner.Tracks[secvec.StructureBase64].Excluded || !p.Inner.Limited() || p.Inner.Vector[30] != 0 || p.Inner.Primary == secvec.StructureBase64 {
			t.Fatal("merged two sources", p.Base64Repeated, p.Inner.Tracks)
		}
	}
}

func TestInnerLimits(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text   string
		tokens int
	}{
		{`{"text":"SELECT item FROM catalogue"}`, 7},
		{`{"text":"SELECT item FROM catalogue`, 0},
		{`{"text":"SELECT item FROM \u0063atalogue"}`, 0},
	} {
		var p secvec.StructureProjection
		_, err := m.DetectPayloadWithStructure([]byte(tc.text), ragel.SyntaxOptions{Languages: ragel.SyntaxAll, InnerLanguages: ragel.SyntaxSQL, MaxTokens: tc.tokens}, func(a secvec.PayloadStructure) { p = a.Structure })
		checkInnerProjection(t, &p)
		if err != nil || !p.Inner.Limited() || p.Inner.Tracks[secvec.StructureRaw].Matched != 0 || p.Limited() != (tc.tokens != 0) {
			t.Fatal("unreported or conflated limits", tc.tokens, err, p.Inner.Tracks[0])
		}
	}
}
