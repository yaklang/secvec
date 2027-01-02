//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestPathOperationScope(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		seg   string
		kind  secvec.HTTPBehavior
		track ragel.TrackKind
	}{
		{"items%3Bsleep+9%3B", secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"report%60sleep+2%60", secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"post%22%26sleep+3%26%22", secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"about%0Asleep+3%0A", secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"files%7C%7Csleep+4", secvec.HTTPBehaviorCommand, ragel.TrackDecoded},
		{"news+AND+12=4--+-", secvec.HTTPBehaviorSQL, ragel.TrackRaw},
		{"tile+or+7%3C%3E15+%23", secvec.HTTPBehaviorSQL, ragel.TrackDecoded},
	} {
		raw := []byte("GET /items/" + tc.seg + "/view HTTP/1.1\r\n\r\n")
		r, trace, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
		if err != nil || !r.Alert || r.Review || r.Incomplete || r.Evidence.Location != secvec.LocPath || r.Evidence.Kind != tc.kind || r.Evidence.Track != tc.track ||
			len(trace) != 1 || trace[0].FormPlus || trace[0].InferredPlus != (tc.track == ragel.TrackDecoded) || trace[0].Bytes != len(tc.seg) || r.Regions.Refocused != 0 {
			t.Errorf("path %q: %+v trace=%+v err=%v", tc.seg, r.Evidence, trace, err)
		}
		legacy, err := f.FilterInto(raw, cfg, nil, w)
		if err != nil || legacy.Evidence.Kind != 0 {
			t.Error("path proof leaked into FilterInto")
		}
	}
	for _, target := range []string{
		"/store/books+and+music", "/math/4+and+6=10", "/math/1+and+2=3+more", "/docs/+and+4=5--", "/end/or+1=2--",
		"/docs/app+and+4=5--example", "/page/a+and+/5=3--", "/docs/sleep+9",
		"/shop/bed%26sleep+2", "/items/a%60sleep+2", "/shop/item%60sleep+2%60sale",
		"/docs/one%3Bsleep+bad%3B", "/a%3Bsleep+2%26", "/a%27%26sleep+3%26%22", "/x%60sleep/2%60",
		"/docs/%7B%7B+data.url+%7D%7D", "/link?label=app%2Band%2B4%3D5--",
	} {
		r, err := d.DetectInto([]byte("GET "+target+" HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if err != nil || r.Evidence.Kind == secvec.HTTPBehaviorSQL || r.Evidence.Kind == secvec.HTTPBehaviorCommand {
			t.Errorf("unverified route %q: %+v err=%v", target, r.Evidence, err)
		}
	}
}
