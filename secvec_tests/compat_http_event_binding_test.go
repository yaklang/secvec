//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestScreenRepeatedEventBinding(t *testing.T) {
	f, cfg, w := screenWorker(t)
	encode := func(v string) string { return labelWire(labelWire(v)) }
	const doc = `{"onclick":"blue","locale":"fr","widgets":["books","分类"],"mode":"onclick=blue"}`
	const rev = `{"mode":"onclick=blue","locale":"fr","widgets":["books","分类"],"onclick":"blue"}`
	for _, option := range []secvec.HTTPStructureOptions{
		{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 1}},
		{},
	} {
		if err := w.SetStructureOptions(option); err != nil {
			t.Fatal(err)
		}
		for _, loc := range []secvec.ParamLocation{secvec.LocCookie, secvec.LocBody, secvec.LocQuery} {
			for _, v := range []string{doc, rev} {
				wire := eventSettingsWire(loc, "settings", encode(v), "")
				legacy, e := f.FilterInto(wire, cfg, nil, w)
				if e != nil || !legacy.Alert || legacy.Resolution != 0 {
					t.Errorf("%s legacy: %t %d %v", loc, legacy.Alert, legacy.Resolution, e)
				}
				r, e := f.ScreenInto(wire, cfg, nil, w)
				if e != nil || r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedMetadata || r.ScoredValues != 1 {
					t.Errorf("%s mode=%v base=%t alert=%t review=%t incomplete=%t signals=%x resolution=%d checked=%d %v", loc, option.Mode, r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Signals, r.Resolution, r.ScoredValues, e)
				}
			}
		}
	}
	for _, v := range []string{
		strings.Replace(doc, "onclick", "onload", 1), strings.Replace(doc, "blue", "Blue", 1),
		strings.Replace(doc, "onclick", "onClick", 1), strings.Replace(doc, "=blue", "=red", 1),
		strings.Replace(doc, "=blue", "=blue()", 1), strings.Replace(doc, "=blue", "=blue.now", 1),
		strings.Replace(doc, "=blue", "=blue;", 1), strings.Replace(doc, "=blue", "=blue ", 1),
		strings.Replace(doc, "books", "onclick=blue", 1), strings.Replace(doc, "locale", "ONCLICK", 1),
		strings.Replace(doc, "books", "<b>books</b>", 1), strings.Replace(doc, "fr", "https://example.test", 1),
		strings.Replace(doc, "fr", "onload=right", 1), strings.Replace(doc, `"blue"`, `["blue"]`, 1),
		doc[:len(doc)-1] + `,"fifth":"label"}`, doc + " ", doc + doc, doc[:len(doc)-1],
		eventSettings,
	} {
		r, err := f.ScreenInto(eventSettingsWire(secvec.LocQuery, "settings", encode(v), ""), cfg, nil, w)
		if err != nil || r.Resolution != 0 {
			t.Errorf("unbound metadata %q: %d %v", v, r.Resolution, err)
		}
	}
	d := encode(doc)
	for _, tc := range []struct{ name, v, suffix string }{
		{"session", d, ""}, {"redirect", d, ""}, {"settings", labelWire(d), ""},
		{"settings", strings.Replace(d, "%2522", "%22", 1), ""}, {"settings", d, "&settings=two"},
		{"settings", d, "&%73ettings=two"}, {"settings", d, "&other=%00"},
	} {
		r, err := f.ScreenInto(eventSettingsWire(secvec.LocQuery, tc.name, tc.v, tc.suffix), cfg, nil, w)
		if err != nil || r.Resolution != 0 || tc.suffix == "&other=%00" && !r.Alert {
			t.Errorf("boundary %s %s: %d %v", tc.name, tc.suffix, r.Resolution, err)
		}
	}
}

func FuzzRepeatedObjectBoundary(f *testing.F) {
	for _, s := range []string{"", "%", "%25", "%253D", "%252B", "%257B%2522x%2522%257D", "%2526&more", "%253B;more"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, sep := range []byte{'&', ';'} {
			first, _, _ := strings.Cut(text, string(sep))
			n, plus, hint := fieldplan.ObjectAssignments().Scan([]byte(text), sep, true)
			_, _, isolated := fieldplan.ObjectAssignments().Scan([]byte(first), sep, true)
			if n != len(first) || plus != strings.Contains(first, "+") || hint != isolated || hint && (plus || n > fieldplan.MaxArgumentBytes) {
				t.Fatalf("cross-field boundary for %q", first)
			}
		}
	})
}
