//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestScreenFieldBehavior(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		line  string
		kind  secvec.HTTPBehavior
		loc   secvec.ParamLocation
		track ragel.TrackKind
	}{
		{"GET /?next_url=javascript:confirm(20) HTTP/1.1", secvec.HTTPBehaviorActiveMarkup, secvec.LocQuery, ragel.TrackRaw},
		{"GET /?itemUrl=javascript%3Aconfirm%282%29 HTTP/1.1", secvec.HTTPBehaviorActiveMarkup, secvec.LocQuery, ragel.TrackDecoded},
		{"GET / HTTP/1.1\r\nCookie: action=javascript:confirm(42)", secvec.HTTPBehaviorActiveMarkup, secvec.LocCookie, ragel.TrackRaw},
		{"GET / HTTP/1.1\r\nCookie: mode=day; id=check.oastify.com", secvec.HTTPBehaviorCallback, secvec.LocCookie, ragel.TrackRaw},
		{"GET / HTTP/1.1\r\nReferer: https://check.oastify.com./", secvec.HTTPBehaviorCallback, secvec.LocHeader, ragel.TrackRaw},
		{"GET / HTTP/1.1\r\nOrigin: https://check.oastify.com", secvec.HTTPBehaviorCallback, secvec.LocHeader, ragel.TrackRaw},
		{"GET /?value=check%252eoastify%252ecom HTTP/1.1", secvec.HTTPBehaviorCallback, secvec.LocQuery, ragel.TrackDecoded},
		{"GET /?to=check.oastify.com%2525252526mode HTTP/1.1", secvec.HTTPBehaviorCallback, secvec.LocQuery, ragel.TrackRaw},
		{"GET /items%3bsleep%201%3b HTTP/1.1", secvec.HTTPBehaviorCommand, secvec.LocPath, ragel.TrackDecoded},
		{"GET / HTTP/1.1\r\nCookie: k=x|echo 'a'|echo \"b\"", secvec.HTTPBehaviorCommand, secvec.LocCookie, ragel.TrackRaw},
		{"GET /?n=1+UNION+SELECT+NULL HTTP/1.1", secvec.HTTPBehaviorSQL, secvec.LocQuery, ragel.TrackRaw},
		{"GET / HTTP/1.1\r\nCookie: theme=x%27%20OR%201%3D1--", secvec.HTTPBehaviorSQL, secvec.LocCookie, ragel.TrackDecoded},
		{"GET / HTTP/1.1\r\nX-Test: \x60id\x60|whoami", secvec.HTTPBehaviorCommand, secvec.LocHeader, ragel.TrackRaw},
		{"GET / HTTP/1.1\r\nCookie: k=plain%60%27%22%24%25%7b%7b", secvec.HTTPBehaviorTemplateProbe, secvec.LocCookie, ragel.TrackDecoded},
		{"GET / HTTP/1.1\r\nX-Test: <xi:include href='https://export.invalid/data'/>", secvec.HTTPBehaviorExternalEntity, secvec.LocHeader, ragel.TrackRaw},
		{"GET / HTTP/1.1\r\nCookie: mode=day; label=style=width:expression(confirm(2))", secvec.HTTPBehaviorActiveMarkup, secvec.LocCookie, ragel.TrackRaw},
		{"GET /?label=style%3Dwidth%3Aexpression%28confirm%282%29%29 HTTP/1.1", secvec.HTTPBehaviorActiveMarkup, secvec.LocQuery, ragel.TrackDecoded},
	} {
		raw := []byte(tc.line + "\r\n\r\n")
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || r.Review || !r.Alert || r.Regions.Refocused != 0 || r.Evidence.Kind != tc.kind || r.Evidence.Location != tc.loc || r.Evidence.Track != tc.track || r.Evidence.Index < 0 || r.Evidence.Index >= r.Regions.Stats.InputFields {
			t.Errorf("%q gave evidence=%+v alert=%v review=%v err=%v", tc.line, r.Evidence, r.Alert, r.Review, err)
		}
		old, err := f.FilterInto(raw, cfg, nil, w)
		if err != nil || old.Evidence.Kind != 0 {
			t.Fatal("screen evidence leaked into legacy inference", err)
		}
	}
}

func TestScreenComputedOutput(t *testing.T) {
	f, cfg, w := screenWorker(t)
	// A made-up outer function keeps the test independent of any
	// particular language implementation or application.
	const open = "fixture(\x60echo "
	const expr = "$((17 - 2))"
	const closeCall = "\x60);"
	for _, tc := range []struct {
		value string
		want  bool
		track ragel.TrackKind
	}{
		{open + expr + closeCall, true, ragel.TrackRaw},
		{"fixture(\x60printf\tvalue=%24((10*20))\x60);", true, ragel.TrackDecoded},
		{open + "label " + expr + " units" + closeCall, true, ragel.TrackRaw},
		{open + "price" + closeCall, false, 0},
		{"echo " + expr, false, 0},
		{open + "\\" + expr + closeCall, false, 0},
		{open + "$((1 2 - 2))" + closeCall, false, 0},
		{open + "$((1 - 2 3))" + closeCall, false, 0},
		{open + "$((17 2))" + closeCall, false, 0},
		{open + "$((17 - ))" + closeCall, false, 0},
		{open + expr + "\x60", false, 0},
		{open + strings.Repeat("x", 192) + expr + closeCall, false, 0},
		{"fixture(\x60echoed " + expr + closeCall, false, 0},
		{open + expr + "\r\nX-Other: " + closeCall, false, 0},
		{"fixture(\x60echo total\x60); " + expr, false, 0},
		{open + expr + closeCall, true, ragel.TrackRaw},
		{"ordinary", false, 0},
	} {
		req := []byte("GET / HTTP/1.1\r\nX-Label: " + tc.value + "\r\n\r\n")
		r, err := f.ScreenInto(req, cfg, nil, w)
		if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorCommand) != tc.want ||
			tc.want && (!r.Alert || r.Review || r.Evidence.Track != tc.track) {
			t.Errorf("%q evidence=%+v alert=%v review=%v err=%v", tc.value, r.Evidence, r.Alert, r.Review, err)
		}
	}
}

func TestScreenBehaviorSurvivesEviction(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	raw := []byte("GET /?q=onload%3Dtest HTTP/1.1\r\nCookie: p=plain%60%27%22%24%25%7b%7b\r\n\r\n")
	r, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || !r.Alert || r.Review || r.Evidence.Kind != secvec.HTTPBehaviorTemplateProbe || r.Evidence.Index != 1 || len(r.Regions.Fields) != 1 || r.Regions.Fields[0].Index == r.Evidence.Index || r.Regions.Refocused != 0 {
		t.Fatalf("discarded signal or unexpected rank, evidence=%+v stats=%+v err=%v", r.Evidence, r.Regions.Stats, err)
	}
	cfg.Limits.MaxRegions = 1
	r, err = d.DetectInto(raw, cfg, nil, w)
	if err != nil || r.Evidence.Kind != 0 || !r.Incomplete || !r.Review && !r.Alert {
		t.Fatal("omitted data was used, or incomplete coverage passed", err)
	}
}
