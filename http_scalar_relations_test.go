//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPRelationSpanGuards(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	scan := func(raw string) {
		t.Helper()
		if _, err := e.prog.ScanStream([]byte(raw), 0, summaryStreamOptions(e, len(raw)), sc); err != nil {
			t.Fatal(err)
		}
	}
	const open = "<script>"
	const closeTag = "</script>"
	const term = "(![]+[])"
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"../etc/passwd", true},
		{"../../etc/passwd", true},
		{"../etc/passwd.notes", false},
		{"../docs and /etc/passwd", false},
		{"../ /etc/passwd", false},
		{"../v/etc/passwd", false},
		{"/etc/passwd", false},
		{"../docs/", false},
	} {
		for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			v := tc.path
			if tr == ragel.TrackDecoded {
				v = strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
			}
			scan(v)
			if got := (trackRelations{sc.Actions(), tr, len(tc.path)}).boundPath(&e.ids); got != tc.want {
				t.Errorf("target %q track=%v got=%t", v, tr, got)
			}
		}
	}
	for _, tc := range []struct {
		data string
		want bool
	}{
		{open + term + closeTag, true},
		{open + closeTag + term, false},
		{term + open + closeTag, false},
		{open + term, false},
		{open + term + closeTag + open + closeTag, false},
		{open + "text" + closeTag, false},
	} {
		scan(tc.data)
		if got := packedScript(sc, e, ragel.TrackRaw, []byte(tc.data)); got != tc.want {
			t.Errorf("element %q got=%t", tc.data, got)
		}
	}
	// An independent call elsewhere in the text is not corroboration.
	for _, tc := range []struct {
		attribute string
		want      bool
	}{
		{`<p style="width:expression(confirm(1))">`, true},
		{`<p style="width:expression(confirm(9))">alert(1)`, false},
		{`<p style="width:calc(1)">confirm(1)`, false},
	} {
		for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			v := tc.attribute
			if tr == ragel.TrackDecoded {
				v = strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
			}
			scan(v)
			if got := (trackRelations{sc.Actions(), tr, len(tc.attribute)}).attributeCall(&e.regs, &e.ids, sc.Stats.BytesTotal, sc.Coordinates()); got != tc.want {
				t.Errorf("attribute %q track=%v got=%t", v, tr, got)
			}
		}
	}
}
