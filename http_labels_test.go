//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	testQuotedList  = `"[\"red\",\"blue\",\"warm_white\",\"large\",\"circle\",\"sample\",\"small\",\"purple\"]"`
	testLabelRecord = `[{"code":"CAT123","title":"Caf\u00e9 \u00e9t\u00e9 \u00e0 l\u00e9gumes \u00e0 c\u00f4t\u00e9 \u00e9t\u00e9"}]`
)

func labelWire(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func TestEncodedLabelGrammar(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, Field: ragel.FieldPercent, MaxBytes: fieldplan.MaxArgumentBytes}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(reduceLabels)
	for _, tc := range []struct {
		v  string
		ok bool
	}{
		{testQuotedList, true}, {testLabelRecord, true},
		{`"[\"one\",\"two\",\"\"]"`, false},
		{`"[\"one\", \"two\",\"more\"]"`, false},
		{`"[\"one\",\"two\",\"../more\"]"`, false},
		{testQuotedList + " suffix", false},
		{strings.Replace(testLabelRecord, "title", "CODE", 1), false},
		{strings.Replace(testLabelRecord, "title", "title1", 1), false},
		{strings.Replace(testLabelRecord, "title", "tit le", 1), false},
		{strings.Replace(testLabelRecord, "CAT", "CAT\t", 1), false},
		{strings.Replace(testLabelRecord, "CAT", "CAT\n", 1), false},
		{strings.Replace(testLabelRecord, "CAT", "CAT..", 1), false},
		{strings.Replace(testLabelRecord, "CAT", "CAT/dir", 1), false},
		{strings.Replace(testLabelRecord, "CAT", "CAT%20", 1), false},
		{strings.Replace(testLabelRecord, "CAT", `ABC\"`, 1), false},
		{strings.Replace(testLabelRecord, `\u00e9`, `\u0000`, 1), false},
		{strings.Replace(testLabelRecord, `\u00e9`, `\u003c`, 1), false},
		{strings.Replace(testLabelRecord, `\u00e9`, `\u00ag`, 1), false},
		{strings.Replace(testLabelRecord, `\u00e9`, `\u200b`, 1), false},
		{strings.Replace(testLabelRecord, `\u00e9`, `\ud800`, 1), false},
		{testLabelRecord[:len(testLabelRecord)-1], false},
	} {
		wire := []byte(labelWire(tc.v))
		for i := 0; i <= len(wire); i++ {
			s.Reset()
			s.Push(wire[:i])
			s.Push(wire[i:])
			s.Finish()
			v, r := s.FieldSyntax().Summary, s.FieldReduction()
			valid := (r[labelPhase] == listDone || r[labelPhase] == recordDone) && r[labelEnd] == v.Bytes && v.Tabs == 0 && v.Newlines == 0
			if valid != tc.ok {
				t.Fatalf("split=%d size=%d valid=%v state=%d", i, len(wire), valid, r[labelPhase])
			}
		}
	}
}

func FuzzEncodedLabels(f *testing.F) {
	for _, q := range []string{testQuotedList, testLabelRecord, "", `[{"id":"a"}]`, `"[\"a\"]"`} {
		f.Add([]byte(q), uint16(5))
	}
	s, _ := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, Field: ragel.FieldPercent, MaxBytes: fieldplan.MaxArgumentBytes}, nil)
	s.SetTokenReducer(reduceLabels)
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > fieldplan.MaxArgumentBytes {
			t.Skip()
		}
		wire := []byte(labelWire(string(b)))
		if len(wire) > fieldplan.MaxArgumentBytes {
			t.Skip()
		}
		j := int(cut) % (len(wire) + 1)
		s.Reset()
		s.Push(wire[:j])
		s.Push(wire[j:])
		s.Finish()
		v, r := s.FieldSyntax().Summary, s.FieldReduction()
		if r[labelEnd] != v.Bytes || v.Tabs != 0 || v.Newlines != 0 {
			return
		}
		switch r[labelPhase] {
		case listDone:
			var inner string
			var values []string
			if json.Unmarshal(b, &inner) != nil || json.Unmarshal([]byte(inner), &values) != nil || len(values) != int(r[labelCount]) {
				t.Fatal("invalid string list accepted")
			}
		case recordDone:
			var records []map[string]string
			if json.Unmarshal(b, &records) != nil || len(records) != 1 || len(records[0]) != int(r[labelCount]) {
				t.Fatal("invalid localized record accepted")
			}
		}
	})
}
