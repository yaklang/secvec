package secvec_tests

import (
	"encoding/base64"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func interpretationTestOptions() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{
		Languages: ragel.SyntaxAll, Sequence: true, Footprint: true,
		InnerLanguages: ragel.SyntaxAll, MarkupRelations: true, HTMLAttributes: true,
		SQLRelations: true, JavaScriptRelations: true, FieldAlternatives: ragel.AllFieldEncodings,
	}
}

func referenceInterpretation(t testing.TB, value string) secvec.Interpretation {
	t.Helper()
	o := interpretationTestOptions()
	o.FieldProfile = true
	o.FieldAlternatives = 0
	s, err := ragel.NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []byte(value) {
		s.Push([]byte{b})
	}
	s.Finish()
	f, ok := s.FieldView(ragel.FieldIdentity)
	v, observed := secvec.ProjectInterpretation(f)
	if !ok || !observed || !v.Complete() || v.Hypothesis || v.Encoding != ragel.FieldIdentity || int(v.Mapped) != len(value) {
		t.Fatal("reference coverage")
	}
	return v
}

func TestInterpretationSchema(t *testing.T) {
	ratio := func(a, b float32) float32 {
		if a <= 0 || b <= 0 {
			return 0
		}
		return min(1, a/b)
	}

	const interpretationSymbols = ".:,;=-_&|!?@#$<>"
	names := secvec.InterpretationFeatureNames()
	seen := map[string]bool{}
	for i, name := range names {
		if name == "" || seen[name] {
			t.Fatal("duplicate or missing feature", i, name)
		}
		seen[name] = true
	}
	if names[0] != "field_length_log" || names[96] != "grammar_sql_keywords" ||
		names[175] != "grammar_sql_terminators" || names[192] != "markup_observed" ||
		names[260] != "sql_observed" || names[272] != "script_observed" ||
		names[312] != "standalone_observed" || names[352] != "grid_present" {
		t.Fatal("schema boundaries")
	}
	for _, text := range []string{"", "a\x00\xff", interpretationSymbols, "title:新闻#8"} {
		v := referenceInterpretation(t, text)
		for i, x := range v.Vector {
			low := float32(0)
			if i >= 24 && i < 44 {
				low = -1
			}
			if !(x >= low && x <= 1) {
				t.Fatal(i, x)
			}
		}
		for j := range interpretationSymbols {
			want := ratio(float32(strings.Count(text, interpretationSymbols[j:j+1])), float32(len(text)))
			if v.Vector[176+j] != want {
				t.Fatal(names[176+j])
			}
		}
	}
	if v, ok := secvec.ProjectInterpretation(ragel.FieldView{}); ok || v.Complete() || (*secvec.Interpretation)(nil).Complete() {
		t.Fatal("missing view")
	}
}

func TestInterpretationPayload(t *testing.T) {
	const value = "select label from items where code = 'A+B'"
	enc := url.QueryEscape(value)
	for _, build := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := build()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			mode      ragel.FieldEncoding
			raw, text string
		}{
			{ragel.FieldPercent, url.PathEscape(value), value},
			{ragel.FieldForm, enc, value},
			{ragel.FieldJSONString, `\u7eff \ud83d\udfe2`, "绿 🟢"},
			{ragel.FieldPercentBase64, url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(value))), value},
			{ragel.FieldDoublePercent, url.PathEscape(url.PathEscape(value)), value},
			{ragel.FieldHTMLReferences, `&lt;p&gt;blue &amp; green&lt;/p&gt;`, "<p>blue & green</p>"},
		} {
			b := []byte(tc.raw)
			var ref secvec.PayloadStructure
			o := interpretationTestOptions()
			o.Field = tc.mode
			o.FieldAlternatives = 0
			o.FieldProfile = true
			old, err := m.DetectPayloadWithStructure(b, o, func(p secvec.PayloadStructure) { ref = p })
			if err != nil || old.Segments != 1 {
				t.Fatal(err)
			}
			for _, mask := range []ragel.FieldSet{0, ragel.AllFieldEncodings, 1 << tc.mode} {
				o.FieldAlternatives = mask
				o.FieldProfile = false
				var got []secvec.PayloadInterpretation
				r, err := m.DetectPayloadWithInterpretations(b, o, func(p secvec.PayloadInterpretation) { got = append(got, p) })
				n := 2
				if mask == ragel.AllFieldEncodings {
					n = 7
				}
				if err != nil || !reflect.DeepEqual(old, r) || len(got) != n {
					t.Fatal("payload parity", tc.mode, err, len(got))
				}
				if got[0].Vector != referenceInterpretation(t, tc.raw).Vector {
					t.Fatal("wire projection")
				}
				for i, p := range got {
					if (i == 0) != (p.Encoding == 0) || i > 0 && p.Encoding <= got[i-1].Encoding || p.Offset != 0 || p.Length != len(b) || p.Lexical != ref.Lexical {
						t.Fatal("segment metadata")
					}
					if p.Hypothesis != (p.Encoding != 0 && p.Encoding != tc.mode) {
						t.Fatal("hypothesis")
					}
					if p.Encoding != tc.mode {
						continue
					}
					x := referenceInterpretation(t, tc.text)
					if !p.Complete() || p.Vector != x.Vector || *(*secvec.FieldVector)(p.Vector[:96]) != ref.Structure.Field ||
						p.Track != ref.Structure.Tracks[secvec.StructureField] || p.Changes != ref.Structure.FieldChanges {
						t.Fatal("field parity", tc.mode)
					}
					for _, e := range p.Track.Evidence[:p.Track.Retained] {
						if e.RawTo <= e.RawFrom || int(e.RawTo) > len(b) {
							t.Fatal("source interval", tc.mode)
						}
					}
					if tc.mode == ragel.FieldForm && mask == ragel.AllFieldEncodings && got[1].Vector == p.Vector {
						t.Fatal("plus ambiguity was collapsed")
					}
				}
			}
		}
	}
}

func TestInterpretationLimits(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	o := interpretationTestOptions()
	var views []secvec.PayloadInterpretation
	collect := func(p secvec.PayloadInterpretation) { views = append(views, p) }
	check := func(text string) {
		t.Helper()
		views = views[:0]
		base, e := m.DetectPayload([]byte(text))
		r, err := m.DetectPayloadWithInterpretations([]byte(text), o, collect)
		if e != nil || err != nil || !reflect.DeepEqual(base, r) || len(views) != 7*r.Segments {
			t.Fatal("payload", err, r.Segments, len(views))
		}
	}
	check("bad%2")
	if !views[0].Complete() || views[1].Complete() || views[1].ErrorAt != 3 || !views[3].Complete() {
		t.Fatal("independent decoding errors")
	}
	o.MaxBytes = 4
	check("blue%20sky")
	for _, v := range views {
		if v.Complete() {
			t.Fatal("short input", v.Encoding)
		}
	}
	o.MaxBytes = 0
	o.MaxTokens = 2
	check("one two three four")
	if views[0].Complete() || views[0].Vector[45] != 1 || views[0].Vector[46] != 0 {
		t.Fatal("token exhaustion")
	}
	o.MaxTokens = 0
	check(strings.Repeat("paragraph text with several words.\n\n", 512))
	if len(views) <= 7 {
		t.Fatal("expected multiple segments")
	}
	last := 0
	for i := 0; i < len(views); i += 7 {
		for j, v := range views[i : i+7] {
			if v.Offset != last || v.Length != views[i].Length || int(v.Encoding) != j {
				t.Fatal("segment alignment")
			}
		}
		last += views[i].Length
	}
	check("")
	for _, bad := range []ragel.SyntaxOptions{{}, {Languages: ragel.SyntaxAll, FieldAlternatives: 1}, {Languages: ragel.SyntaxAll, Field: 255}} {
		for _, b := range [][]byte{nil, []byte("abc")} {
			r, err := m.DetectPayloadWithInterpretations(b, bad, collect)
			if err == nil || !r.Review || !r.Incomplete || len(views) != 0 {
				t.Fatal("accepted malformed configuration")
			}
		}
	}
	if _, err = m.DetectPayloadWithInterpretations(nil, o, nil); err == nil {
		t.Fatal("missing visitor")
	}
}
