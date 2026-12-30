package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
)

func TestMorphemeAttributeCorroboration(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var doc morpheme.DocumentFacts
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"<div style=\"height:expression(confirm(17))\">entry</div>", true},
		{"<p style='height:expression(alert(38))'>x</p>", true},
		{"<a title=\"height:expression(confirm(17))\">entry</a>", false},
		{"<a data-style=\"height:expression(confirm(17))\">entry</a>", false},
		{"<a style='height:expression(alert(17)'>entry</a>", false},
		{"<a style='height:calc(3)' title='alert(17)'>entry</a>", false},
		{"<a style='height:expression(trim(3))'>alert(17)</a>", false},
		{"<a style='height:expression(alert(17))'", false},
		{"<a style='height:expression(trim(17))' href='x'>alert(1)</a>", false},
		{"<p style='height:expression(alert(17xyz))'>x</p>", false},
		{"<p style='height:expression(alert(,))'>x</p>", false},
		{"<p style='height:expression(alert(1 2))'>x</p>", false},
		{"<p style='height:expression(alert(289173))'>x</p>", true},
		{"~~~\n<a style='height:expression(alert(17))'>x</a>\n~~~", false},
	} {
		raw := []byte(tc.s)
		if _, err := e.prog.ScanStream(raw, 0, summaryStreamOptions(e, len(raw)), sc); err != nil {
			t.Fatal(err)
		}
		payloadDocumentPlan.Append(raw, defaultTargetSegmentBytes, nil, &doc)
		w := doc.Select(morpheme.FieldSelection{})
		if w == nil {
			t.Fatal("missing whole document grammar")
		}
		d := (*familyTrace)(nil).activeIsland(w, sc, e)
		if d.recover != tc.want || d.recover && (d.family != ClassXSS || int(d.start) != strings.Index(tc.s, "style=") || int(d.end) != strings.Index(tc.s, ">")) {
			label, p := (*familyTrace)(nil).predictRelation(w)
			t.Errorf("%q expected %t, got %+v (%s %.3f)", tc.s, tc.want, d, label, p)
		}
	}
}
