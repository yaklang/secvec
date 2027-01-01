//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"testing"
)

func TestHistoryOperations(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, e := secvec.DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	for _, opt := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}}, {}} {
		if e := w.SetStructureOptions(opt); e != nil {
			t.Fatal(e)
		}
		for _, body := range []string{
			historyBody(recordedCrumb, recordedSpan),
			historyBody(recordedCrumb, ""), historyBody("", recordedSpan),
			historyBody(recordedCrumb+","+recordedCrumb, recordedSpan),
		} {
			req := historyRequest(body)
			r, e := d.DetectInto(req, cfg, nil, w)
			if e != nil || !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Attribution != (secvec.HTTPAttribution{}) || r.Resolution != secvec.HTTPResolvedMetadata || r.Outcome != secvec.HTTPReviewNotNeeded {
				t.Fatalf("mode=%d bytes=%d base=%v alert=%v review=%v incomplete=%v resolution=%v scored=%d err=%v", opt.Mode, len(body), r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution, r.ScoredValues, e)
			}
			legacy, e := f.FilterInto(req, cfg, nil, w)
			if e != nil || legacy.Resolution != 0 {
				t.Fatal("unexpected legacy resolution", e)
			}
		}
	}
}

func TestPassiveLinksKeepTheirFieldRole(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		alert  bool
	}{
		{"/catalog?banner=//cdn.example.test/media&lang=en", false},
		{"/articles/metadata?cover=%2F%2Fcdn.example.test%2Fimages%2Fpreview", false},
		{"/settings?caption=//news.example.test/archive", false},
		{"/assets/widget.js?ver=//cdn.example.test/release", false},
		{"/assets/widget.css?Version=%2F%2Fcdn.example.test%2Frelease", false},
		{"/assets/widget.js?next=//cdn.example.test/release", true},
		{"/catalog?next=//cdn.example.test/media&lang=en", true},
		{"/redirect?url=//cdn.example.test/media", true},
	} {
		raw := []byte("GET " + tc.target + " HTTP/1.1\r\nHost: store.test\r\n\r\n")
		if r, err := d.DetectInto(raw, cfg, nil, w); err != nil || r.Alert != tc.alert {
			t.Errorf("%s: alert=%v want=%v behavior=%d err=%v", tc.target, r.Alert, tc.alert, r.Evidence.Kind, err)
		}
	}
}
