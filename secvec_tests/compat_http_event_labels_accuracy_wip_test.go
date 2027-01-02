//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestScreenEventLabels(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range []secvec.HTTPStructureOptions{
		{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}},
		{},
	} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for _, loc := range []secvec.ParamLocation{secvec.LocQuery, secvec.LocCookie, secvec.LocBody} {
			raw := eventSettingsWire(loc, "settings", labelWire(eventSettings), "")
			legacy, err := f.FilterInto(raw, cfg, nil, w)
			if err != nil || !legacy.Alert || legacy.Resolution != 0 {
				t.Fatalf("%s: legacy decision changed: %v", loc, err)
			}
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedMetadata ||
				r.ScoredValues != 1 || r.ValueTrees == 0 || r.Attribution != (secvec.HTTPAttribution{}) || r.Outcome != secvec.HTTPReviewNotNeeded {
				t.Fatalf("%s mode %d: base=%t alert=%t review=%t resolution=%d trees=%d err=%v", loc, opt.Mode, r.BaseAlert, r.Alert, r.Review, r.Resolution, r.ValueTrees, err)
			}
			// Reuse the same slot with a call instead of a plain label.
			active := strings.Replace(eventSettings, "=blue", "=paint()", 1)
			r, err = d.DetectInto(eventSettingsWire(loc, "settings", labelWire(active), ""), cfg, nil, w)
			if err != nil || !r.Alert || r.Resolution != 0 || r.Review {
				t.Fatalf("%s mode %d: call lost: %v", loc, opt.Mode, err)
			}
		}
	}
}

func TestEventLabelCapture(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
	raw := eventSettingsWire(secvec.LocQuery, "settings", labelWire(eventSettings), "")
	for _, tc := range []struct {
		input secvec.HTTPInputState
		want  secvec.HTTPAction
	}{
		{secvec.HTTPInputComplete, secvec.HTTPAllow},
		{secvec.HTTPInputUnknown, secvec.HTTPObserve},
		{secvec.HTTPInputPartial, secvec.HTTPReview},
	} {
		r, advice, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: tc.input})
		if err != nil || !r.BaseAlert || r.Alert || r.Resolution != secvec.HTTPResolvedMetadata || advice.Action != tc.want ||
			(tc.input != secvec.HTTPInputComplete) != (advice.Reasons&secvec.HTTPUnverifiedInput != 0) {
			t.Errorf("input %d: action=%s reasons=%#x resolution=%d err=%v", tc.input, advice.Action, advice.Reasons, r.Resolution, err)
		}
	}
}
