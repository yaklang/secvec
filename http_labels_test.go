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
	var s FieldSession
	observe := argumentLabelReader(t, ragel.FieldPercent)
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
			argumentQueryValue(t, &s, wire, i)
			r := observe(wire, i)
			valid := (r.phase == listDone || r.phase == recordDone) && r.end == int(r.summary.Bytes) && r.summary.Tabs == 0 && r.summary.Newlines == 0
			if valid != tc.ok {
				t.Fatalf("split=%d size=%d valid=%v state=%d", i, len(wire), valid, r.phase)
			}
		}
	}
}

func FuzzEncodedLabels(f *testing.F) {
	for _, q := range []string{testQuotedList, testLabelRecord, "", `[{"id":"a"}]`, `"[\"a\"]"`} {
		f.Add([]byte(q), uint16(5))
	}
	var s FieldSession
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		observe := argumentLabelReader(t, ragel.FieldPercent)
		wire := []byte(labelWire(string(b)))
		j := int(cut) % (len(wire) + 1)
		argumentQueryValue(t, &s, wire, j)
		r := observe(wire, j)
		if r.end != int(r.summary.Bytes) || r.summary.Tabs != 0 || r.summary.Newlines != 0 {
			return
		}
		if len(wire) > fieldplan.MaxArgumentBytes && (r.phase == listDone || r.phase == recordDone) {
			t.Fatal("accepted an over-budget label")
		}
		switch r.phase {
		case listDone:
			var inner string
			var values []string
			if json.Unmarshal(b, &inner) != nil || json.Unmarshal([]byte(inner), &values) != nil || len(values) != r.count {
				t.Fatal("invalid string list accepted")
			}
		case recordDone:
			var records []map[string]string
			if json.Unmarshal(b, &records) != nil || len(records) != 1 || len(records[0]) != r.count {
				t.Fatal("invalid localized record accepted")
			}
		}
	})
}
