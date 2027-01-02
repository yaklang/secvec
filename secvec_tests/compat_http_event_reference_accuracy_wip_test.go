//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestEventReferenceBinding(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, opt := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for _, loc := range []secvec.ParamLocation{secvec.LocCookie, secvec.LocQuery, secvec.LocBody} {
			for d := 1; d <= 2; d++ {
				encode := func(x string) string {
					x = labelWire(x)
					if d == 2 {
						x = labelWire(x)
					}
					return x
				}
				for _, doc := range []string{eventReferenceDoc, `{"params":"onclick=blue","id":"catalog","ref":"https://shop.example.test/","onclick":"blue"}`} {
					wire := eventSettingsWire(loc, "settings", encode(doc), "")
					old, e := f.FilterInto(wire, cfg, nil, w)
					if e != nil || !old.Alert || old.Resolution != 0 {
						t.Errorf("%s legacy: %v %v", loc, old.Alert, e)
					}
					r, e := f.ScreenInto(wire, cfg, nil, w)
					if e != nil || r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedMetadata || r.ScoredValues != 1 || r.ValueTrees == 0 || r.Attribution != (secvec.HTTPAttribution{}) {
						t.Errorf("mode=%d loc=%s depth=%d bytes=%d base=%t alert=%t review=%t resolved=%v scored=%d err=%v", opt.Mode, loc, d, len(doc), r.BaseAlert, r.Alert, r.Review, r.Resolution, r.ScoredValues, e)
					}
				}
				raw := eventSettingsWire(loc, "settings", encode(strings.Replace(eventReferenceDoc, "=blue\"", "=paint()\"", 1)), "")
				r, err := f.ScreenInto(raw, cfg, nil, w)
				if err != nil || !r.Alert || r.Resolution != 0 {
					t.Errorf("lost independent call: %v", err)
				}
			}
		}
	}
}
