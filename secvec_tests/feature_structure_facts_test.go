//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
)

func detachedStructureOptions() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Field: ragel.FieldForm, InnerLanguages: ragel.SyntaxAll,
		XMLAttributes: true, XMLContent: true, HTMLAttributes: true, ResourceRelations: true, MarkupRelations: true, JavaScriptRelations: true,
		SQLRelations: true, Sequence: true, FieldProfile: true, FieldAlternatives: ragel.AllFieldEncodings, FieldGrams: true, Footprint: true, MaxFieldEdits: 256}
}

func TestDetachedStructureFacts(t *testing.T) {
	m, err := sv.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var saved []*sv.StructureObservation
	var original []sv.PayloadStructure
	var readings [][]sv.Interpretation
	var empty sv.StructureObservation
	var cleared sv.StructureProjection
	cleared.Vector[0] = 1
	f0 := empty.Facts()
	if empty.Capture(sv.StructureFacts{}) || f0.ProjectInto(&cleared) || cleared.Vector[0] != 0 || cleared.FieldErrorAt != -1 {
		t.Fatal("unobserved grammar treated as present")
	}
	for row, src := range []string{
		"one%20two+three",
		"weekly count (2 + 3) * 4",
		"Alice &amp; Bob",
		"items %3Cspan%3Eblue%3C%2Fspan%3E",
		"display(color, size)",
		"release %=incomplete%2",
		strings.Repeat("a%20b%2bc", 90),
		strings.Repeat("alpha note.\n\n", 720),
		strings.Repeat("x", 4000),
		"One 𝐀𝐁, two words",
	} {
		opts := detachedStructureOptions()
		if row == 4 {
			opts.MaxTokens = 2
		}
		if row == 8 {
			opts.MaxBytes = 61
		}
		raw := []byte(src)
		start := len(original)
		expected, e := m.DetectPayloadWithStructure(raw, opts, func(p sv.PayloadStructure) {
			original = append(original, p)
			readings = append(readings, nil)
		})
		if e != nil {
			t.Fatal(e)
		}
		byOffset := make(map[int]int)
		for i := start; i < len(original); i++ {
			byOffset[original[i].Offset] = i
		}
		_, e = m.DetectPayloadWithInterpretations(raw, opts, func(q sv.PayloadInterpretation) {
			i, ok := byOffset[q.Offset]
			if !ok {
				t.Fatalf("unmatched segment %d", q.Offset)
			}
			readings[i] = append(readings[i], q.Interpretation)
		})
		if e != nil {
			t.Fatal(e)
		}
		actual, e := m.DetectPayloadWithFacts(raw, opts, func(off, n int, f sv.StructureFacts) {
			i := len(saved)
			if i >= len(original) || original[i].Offset != off || original[i].Length != n {
				t.Fatalf("wrong source interval at %d", i)
			}
			obs := new(sv.StructureObservation)
			if !obs.Capture(f) {
				t.Fatalf("no observations at %d", i)
			}
			saved = append(saved, obs)
		})
		if e != nil || !reflect.DeepEqual(actual, expected) || len(saved) != len(original) || len(saved) == start {
			t.Fatalf("delivery changed row %d, %v", row, e)
		}
		clear(raw)
	}
	for i := len(saved) - 1; i >= 0; i-- {
		f := saved[i].Facts()
		lex, ok := f.Lexical()
		if !ok || lex != original[i].Lexical {
			t.Errorf("segment %d lexical measurements", i)
		}
		for round := 0; round < 2; round++ {
			var out sv.StructureProjection
			if !f.ProjectInto(&out) || !reflect.DeepEqual(out, original[i].Structure) {
				t.Fatalf("segment %d round %d differs", i, round)
			}
			var got []sv.Interpretation
			n := f.VisitInterpretations(func(v sv.Interpretation) { got = append(got, v) })
			if n == 0 || !reflect.DeepEqual(got, readings[i]) {
				t.Fatalf("views for segment %d got %d want %d", i, n, len(readings[i]))
			}
		}
	}
}

func TestDetachedHTTPStructureFacts(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("POST /?q=blue%20sky&k=hello HTTP/1.1\r\nCookie: theme=blue%20sky+two\r\nContent-Type: application/json\r\n\r\n{\"label\":\"sky\\u0020blue+two\"}")
	type retained struct {
		snapshot               sv.StructureObservation
		expected               sv.StructureProjection
		views                  []sv.Interpretation
		projections, delivered int
	}
	samples := map[int]*retained{}
	get := func(i int) *retained {
		if samples[i] == nil {
			samples[i] = new(retained)
		}
		return samples[i]
	}
	o := detachedStructureOptions()
	o.Field = ragel.FieldIdentity
	opts := sv.HTTPStructureOptions{Mode: sv.HTTPStructureAll, CookiePercent: true, Track: o,
		Visit: func(i int, p sv.StructureProjection) { s := get(i); s.projections++; s.expected = p },
		VisitFacts: func(i int, f sv.StructureFacts) {
			s := get(i)
			s.delivered++
			if !s.snapshot.Capture(f) {
				t.Errorf("missing field %d", i)
			}
		},
		VisitInterpretation: func(i int, v sv.Interpretation) { s := get(i); s.views = append(s.views, v) },
	}
	if err = w.SetStructureOptions(opts); err != nil {
		t.Fatal(err)
	}
	if _, err = d.DetectInto(data, cfg, nil, w); err != nil {
		t.Fatal(err)
	}
	clear(data)
	opts.Visit, opts.VisitFacts, opts.VisitInterpretation = nil, nil, nil
	if err = w.SetStructureOptions(opts); err != nil {
		t.Fatal(err)
	}
	if _, err = d.DetectInto([]byte("GET /?message=unrelated HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w); err != nil {
		t.Fatal(err)
	}
	var query, cookie, body bool
	for i, s := range samples {
		if s.projections != 1 || s.delivered != 1 {
			t.Errorf("field %d projected %d delivered %d", i, s.projections, s.delivered)
		}
		f := s.snapshot.Facts()
		var o sv.StructureProjection
		if !f.ProjectInto(&o) || !reflect.DeepEqual(o, s.expected) {
			t.Fatalf("field %d source or vector changed", i)
		}
		var got []sv.Interpretation
		f.VisitInterpretations(func(v sv.Interpretation) { got = append(got, v) })
		if !reflect.DeepEqual(got, s.views) {
			t.Errorf("field %d alternate interpretations changed", i)
		}
		if _, ok := f.Lexical(); ok {
			t.Fatal("HTTP field identified as a standalone segment")
		}
		query = query || o.Vector[113] == 1
		body = body || o.Vector[114] == 1
		cookie = cookie || o.Vector[116] == 1
	}
	if !query || !body || !cookie {
		t.Fatalf("missing roles query=%v body=%v cookie=%v", query, body, cookie)
	}
}
