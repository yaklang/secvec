//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestArgumentOperationInField(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, o := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, MaxBytes: 1}} {
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			value string
			extra string
			want  secvec.HTTPBehavior
		}{
			{"sh -c 'printf color'", "", secvec.HTTPBehaviorCommand},
			{"$SHELL -c 'printf color'", "", secvec.HTTPBehaviorCommand},
			{"${SHELL} -c 'printf color'", "", secvec.HTTPBehaviorCommand},
			{"${SHELL} -c 'printf color'", "%", 0},
			{"${SHELL} -c", "&shade=" + url.QueryEscape("'printf color'"), 0},
			{"sh -c 'printf color'", "%00", 0},
			{"sh -c 'printf color'", "%0a", 0},
			{"${editor} -c 'printf color'", "", 0},
			{"$SHELL -C 'color'", "", 0},
			{"<?php include('/themes/blue.inc'); ?>", "", secvec.HTTPBehaviorServerScript},
			{"<?php require('/a/b/c/d/blue.inc'); ?>", "", secvec.HTTPBehaviorServerScript},
			{"<?php require('/a/b/c/d/f/blue.inc'); ?>", "", 0},
			{"<?php require('/a/b c/d/blue.inc'); ?>", "", 0},
			{"<?php require('/a/b/c/d/blue.inc\"); ?>", "", 0},
			{"<?php require('/a/b/c/d/blue.inc');", "", 0},
			{"<?php require('/a/b//d/e/blue.inc'); ?>", "", 0},
			{"<?php require('/a/b/c/$e/blue.inc'); ?>", "", 0},
		} {
			uri := strings.ReplaceAll(url.QueryEscape(tc.value), "+", "%20") + tc.extra
			r, err := f.ScreenInto([]byte("GET /colors?name="+uri+" HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w)
			if err != nil || r.Evidence.Kind != tc.want || tc.want != 0 && (!r.Alert || r.Review || r.Incomplete || r.Evidence.Location != secvec.LocQuery || r.Evidence.Track != ragel.TrackRaw) {
				t.Fatalf("mode=%d value=%q extra=%q evidence=%+v err=%v", o.Mode, tc.value, tc.extra, r.Evidence, err)
			}
		}
	}
}
