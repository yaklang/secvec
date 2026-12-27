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

func TestNativeFieldMappingLimit(t *testing.T) {
	// Alternate gaps to create exactly one run per repetition.
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{
		Languages: ragel.SyntaxJSON, Field: ragel.FieldPercent, MaxFieldEdits: 2 * ragel.MaxSyntaxEdits,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{ragel.MaxSyntaxEdits, ragel.MaxSyntaxEdits + 1} {
		s.Reset()
		s.Push([]byte(strings.Repeat("%61x%62yz", n)))
		s.Finish()
		m := s.FieldSyntax()
		if m.MapLimited || m.EditRuns() != n || nativeFieldMapped(m, ragel.FieldPercent) != (n <= ragel.MaxSyntaxEdits) {
			t.Fatalf("native proof followed the optional mapping budget at %d runs", n)
		}
	}
}

func TestEncodedLabels(t *testing.T) {
	f, cfg, w := screenWorker(t)
	list := labelWire(testQuotedList)
	record := labelWire(testLabelRecord)
	for _, mode := range []HTTPStructureOptions{{}, {Mode: HTTPStructureSelected}, {Mode: HTTPStructureAdaptive},
		{Mode: HTTPStructureAll}, {Mode: HTTPStructureAll, MaxFields: 1, MaxBytes: 10},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxAll, MaxFieldEdits: 512}},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}}, {}} {
		if err := w.SetStructureOptions(mode); err != nil {
			t.Fatal(err)
		}
		run := func(target, cookie string) HTTPFilterResult {
			t.Helper()
			headers := "Host: example.test\r\n"
			if cookie != "" {
				headers += "Cookie: " + cookie + "\r\n"
			}
			r, err := f.ScreenInto([]byte("GET /catalog?"+target+" HTTP/1.1\r\n"+headers+"\r\n"), cfg, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		for i, q := range [][2]string{{"set=" + list, ""}, {"view=short", "recent=" + record}} {
			r := run(q[0], q[1])
			if r.Alert || r.Review || r.Incomplete || r.Resolution != HTTPResolvedMetadata || !r.BaseAlert ||
				(i == 0) != (r.Signals == HTTPEncodedPath) || r.Attribution.Source != "" {
				t.Errorf("case %d mode %d resolution %d base=%t alert=%t review=%t flags=%x", i, mode.Mode, r.Resolution, r.BaseAlert, r.Alert, r.Review, r.Signals)
			}
		}
		for i, q := range [][2]string{
			{"set=" + list + "&set=a", ""},
			{"set=" + list + "&other=%00", ""},
			{"other=%00&set=" + list, ""},
			{"set=" + list + "&other=" + list, ""},
			{"set=" + list + "%20", ""},
			{"set=" + list[:len(list)-3], ""},
			{"target=" + list, ""},
			{"set=" + list, "recent=" + record},
			{"a=1", "recent=" + record + "; recent=new"},
			{"other=%00", "recent=" + record},
			{"a=1", "recent=" + record + "%00"},
			{"a=1", "recent=" + strings.Replace(record, "title", "code", 1)},
		} {
			r := run(q[0], q[1])
			if r.Resolution != 0 || (!r.Alert && !r.Review) {
				t.Errorf("case %d mode %d unaccounted evidence resolution=%d flags=%x", i, mode.Mode, r.Resolution, r.Signals)
			}
		}
	}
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
