package secvec_tests

import (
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
