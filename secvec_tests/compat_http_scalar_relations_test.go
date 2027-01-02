//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPScalarRelationsBeforeSelection(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	request := func(q string) []byte { return []byte("GET /catalog?" + q + " HTTP/1.1\r\nHost: local.example\r\n\r\n") }
	escaped := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	for _, tc := range []struct {
		q     string
		kind  secvec.HTTPBehavior
		track ragel.TrackKind
	}{
		{"a=" + escaped("OR 42<>10--"), secvec.HTTPBehaviorSQL, ragel.TrackDecoded},
		{"a=" + escaped("| ls -a /samples/"), secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"a=" + escaped("|| dir E:\\Images\\*"), secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"a=one&b=two&c=" + escaped("3 AND left(version(),2)=9"), secvec.HTTPBehaviorSQL, ragel.TrackDecoded},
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
		if err != nil || x.Evidence.Kind != tc.kind || tc.kind != 0 && (!x.Alert || x.Review || x.Attribution.Source != secvec.HTTPAlertBehavior || x.Evidence.Track != tc.track || x.Evidence.Location != secvec.LocQuery) {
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
	if err != nil || x.Evidence.Kind != secvec.HTTPBehaviorSQL || !x.Alert || x.Review || len(x.Regions.Fields) != 1 || x.Evidence.Index == x.Regions.Fields[0].Index {
		t.Fatalf("K=1 evidence=%+v retained=%d err=%v", x.Evidence, len(x.Regions.Fields), err)
	}
	cfg.Limits.MaxBytes = 12
	x, err = d.DetectInto(request("a="+escaped("OR 42<>10-- comments")), cfg, nil, w)
	if err != nil || !x.Incomplete || (!x.Alert && !x.Review) || x.Evidence.Kind != 0 {
		t.Fatalf("partial field established evidence %+v incomplete=%t err=%v", x.Evidence, x.Incomplete, err)
	}
}
