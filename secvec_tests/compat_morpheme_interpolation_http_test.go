//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeInterpolationFieldEvidence(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	const assignment = "{% set task = 'blue' %}{{ task.execute() }}"
	for _, expr := range []string{foldedExpression, "｛｛ 𝐜𝐨𝐥𝐨𝐫() ｝｝", "{{ 𝐜𝐨𝐥𝐨𝐫.get() }}", assignment} {
		for _, mode := range []string{"query", "form", "json", "http"} {
			raw, span := islandRequest(t, mode, expr)
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(prior, sh) {
				t.Fatalf("candidate parity for %s", mode)
			}
			if len(r.Candidates) != 1 || r.Candidates[0].Source != "morpheme.interpolation" || r.Candidates[0].Family != secvec.ClassSSTI {
				t.Errorf("%s missing interpolation evidence: %+v", mode, r.Candidates)
			}
			i := bytes.Index(raw, span)
			if !r.Alert || r.Review || !r.Coverage.Complete || sh.WouldBlock() ||
				r.Family != secvec.ClassSSTI || !r.Evidence.Localized || i < 0 || r.Evidence.Start != i || r.Evidence.End != i+len(span) ||
				r.Evidence.Decoded != (mode != "json" || expr != assignment) || r.Attribution == string(secvec.HTTPAlertMorpheme) && (r.Uncertainty&secvec.RequiresFieldContext == 0 ||
				r.ShouldBlock(secvec.DetectionPolicy{Source: secvec.HTTPRequestRisk, AlertAt: .01, BlockAt: .02})) {
				t.Errorf("%s %q alert=%t review=%t family=%q source=%s evidence=%+v context=%d blocked=%t", mode, expr, r.Alert, r.Review, r.Family, r.Attribution, r.Evidence, r.Uncertainty, sh.WouldBlock())
			}
		}
	}
	// A complete expression in the second field already has independent
	// evidence. Its primary candidate and coordinates must stay local.
	const right = "{{ job.execute() }}"
	for _, left := range []string{"yellow", "{% set job = 'blue' %}"} {
		raw := bulkRequest("application/json", `{"left":"`+left+`","right":"`+right+`"}`)
		_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
		start := bytes.Index(raw, []byte(right))
		if err != nil || !r.Alert || r.Attribution != string(secvec.HTTPAlertValue) || r.Family != secvec.ClassSSTI || sh.WouldBlock() ||
			!r.Evidence.Localized || r.Evidence.Start != start || r.Evidence.End != start+len(right) ||
			len(r.Candidates) == 0 || r.Candidates[0].Source != "morpheme.island" {
			t.Errorf("changed independent expression %v %+v", err, r.Evidence)
		}
	}
	twice, _ := islandRequest(t, "query", url.QueryEscape(foldedExpression))
	for _, raw := range [][]byte{
		twice,
		bulkRequest("application/json", `{"left":"{% set job = 'blue' %}","right":"{{ job.execute","last":"() }}"}`),
		bulkRequest("application/json", `{"left":"＄｛｛８","right":"＋３｝｝"}`),
		bulkRequest("application/json", `{"info":"template ＄｛｛８＋３｝｝"}`),
		bulkRequest("text/plain", foldedExpression),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nUser-Agent: " + foldedExpression + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nReferer: " + foldedExpression + "\r\n\r\n"),
	} {
		r, _, _, err := e.TraceHTTPInto(raw, w)
		if err != nil || r.Family == secvec.ClassSSTI {
			t.Errorf("unexpected field interpolation %v %+v", err, r)
		}
	}
}

func TestMemberApplicationNeedsContext(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	for _, s := range []string{
		"new Palette().evaluate('blue')",
		"new Widget().execute(command: 'blue')",
		"['blue','green'].execute().first",
	} {
		for _, mode := range []string{"query", "form", "json"} {
			term := url.QueryEscape(s)
			value := "expression=" + term
			if mode == "json" {
				term = s
				value = `{"expression":"` + s + `"}`
			}
			raw, err := secvec.FrameModeBytes(mode, value)
			if err != nil {
				t.Fatal(err)
			}
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			start := bytes.Index(raw, []byte(term))
			if err != nil || !reflect.DeepEqual(prior, sh) || !reflect.DeepEqual(r.DetectionResult, p) ||
				!r.Alert || r.Family != secvec.ClassSSTI || r.Uncertainty&secvec.RequiresFieldContext == 0 || sh.WouldBlock() ||
				!r.Evidence.Localized || r.Evidence.Start != start || r.Evidence.End != start+len(term) ||
				len(r.Candidates) != 1 || r.Candidates[0].Source != "morpheme.interpolation" {
				t.Errorf("application %s %q family=%s src=%s span=%+v candidates=%v", mode, s, r.Family, r.Attribution, r.Evidence, r.Candidates)
			}
		}
		for _, raw := range [][]byte{
			bulkRequest("application/json", `{"message":"`+s+`"}`),
			bulkRequest("application/json", `{"expression":"blue","notes":"`+s+`"}`),
			bulkRequest("text/plain", s),
			[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nUser-Agent: " + s + "\r\n\r\n"),
		} {
			_, _, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
			if err != nil || r.Attribution == string(secvec.HTTPAlertMorpheme) && r.Family == secvec.ClassSSTI ||
				len(r.Candidates) > 0 && r.Candidates[0].Source == "morpheme.interpolation" {
				t.Errorf("borrowed field role %v %+v", err, r.Evidence)
			}
		}
	}
	o := morpheme.NewWorkspace()
	for _, s := range []string{
		"new Palette().render('blue')", "old Palette().evaluate('blue')",
		"new Widget().execute(color: 'blue')", "new Widget().execute('blue')",
		"['blue','gray'].list().first", "['blue'].execute()",
		"new Widget().execute(command: '')", "new Palette().evaluate('blue') extra",
	} {
		if d := assessEvidence(t, secvec.IslandApplication, reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{})); d.Recovered {
			t.Errorf("accepted application %q", s)
		}
	}
}
