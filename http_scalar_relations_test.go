//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPRelationSpanGuards(t *testing.T) {
	p, err := compiledFieldObservations()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	scan := func(raw string, track ragel.TrackKind, width int, relation uint64) bool {
		t.Helper()
		var matches uint64
		var emitted int
		if err := sc.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			emitted++
			bits, ok := o.Literals(track).Classes(vecplan.ScopedRelations())
			if !ok || o.Meta().Length(track) != width || o.Index() != 0 {
				t.Fatalf("missing relation on %v, width=%d want %d", track, o.Meta().Length(track), width)
			}
			matches = bits
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := sc.Push(0, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		if _, err := sc.Finish(); err != nil {
			t.Fatal(err)
		}
		if emitted != 1 {
			t.Fatalf("%d relation deliveries", emitted)
		}
		return matches&relation != 0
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
			if got := scan(v, tr, len(tc.path), vecplan.RelativeSystemPath); got != tc.want {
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
		if got := scan(tc.data, ragel.TrackRaw, len(tc.data), vecplan.SymbolicScript); got != tc.want {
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
			if got := scan(v, tr, len(tc.attribute), vecplan.StyleExpressionCall); got != tc.want {
				t.Errorf("attribute %q track=%v got=%t", v, tr, got)
			}
		}
	}
}
