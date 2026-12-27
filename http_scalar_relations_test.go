//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPScalarRelationsBeforeSelection(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	request := func(q string) []byte { return []byte("GET /catalog?" + q + " HTTP/1.1\r\nHost: local.example\r\n\r\n") }
	escaped := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	for _, tc := range []struct {
		q     string
		kind  HTTPBehavior
		track ragel.TrackKind
	}{
		{"a=" + escaped("OR 42<>10--"), HTTPBehaviorSQL, ragel.TrackDecoded},
		{"a=" + escaped("| ls -a /samples/"), HTTPBehaviorCommand, ragel.TrackDecoded},
		{"a=" + escaped("|| dir E:\\Images\\*"), HTTPBehaviorCommand, ragel.TrackDecoded},
		{"a=one&b=two&c=" + escaped("3 AND left(version(),2)=9"), HTTPBehaviorSQL, ragel.TrackDecoded},
		{"a=or&b=42%3C%3E10--", 0, 0},
		{"a=%7C&b=" + escaped("ls -a /samples/"), 0, 0},
		{"a=" + escaped("A recipe or 2=3--"), 0, 0},
		{"a=" + escaped("AND 1=2-- release notes"), 0, 0},
		{"a=" + escaped("select left(version(),2) from report"), 0, 0},
		{"a=" + escaped("weekly | ls -a /samples/"), 0, 0},
		{"a=" + escaped("OR 42<>10"), 0, 0},
		{"a=quiet", 0, 0},
	} {
		raw := request(tc.q)
		x, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || x.Evidence.Kind != tc.kind || tc.kind != 0 && (!x.Alert || x.Review || x.Attribution.Source != HTTPAlertBehavior || x.Evidence.Track != tc.track || x.Evidence.Location != LocQuery) {
			t.Errorf("query %q evidence=%+v alert=%t review=%t err=%v", tc.q, x.Evidence, x.Alert, x.Review, err)
		}
		old, err := f.FilterInto(raw, cfg, nil, w)
		if err != nil || old.Evidence.Kind != 0 {
			t.Fatalf("legacy filter changed for %q", tc.q)
		}
	}
	// A higher-ranked field must not displace an established witness.
	raw := request("a=" + escaped("OR 42<>10--") + "&b=" + escaped("<script>1</script>"))
	x, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || x.Evidence.Kind != HTTPBehaviorSQL || !x.Alert || x.Review || len(x.Regions.Fields) != 1 || x.Evidence.Index == x.Regions.Fields[0].Index {
		t.Fatalf("K=1 evidence=%+v retained=%d err=%v", x.Evidence, len(x.Regions.Fields), err)
	}
	cfg.Limits.MaxBytes = 12
	x, err = d.DetectInto(request("a="+escaped("OR 42<>10-- comments")), cfg, nil, w)
	if err != nil || !x.Incomplete || (!x.Alert && !x.Review) || x.Evidence.Kind != 0 {
		t.Fatalf("partial field established evidence %+v incomplete=%t err=%v", x.Evidence, x.Incomplete, err)
	}
}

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
