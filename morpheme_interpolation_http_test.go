//go:build minirehs_regions

package secvec

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMorphemeInterpolationFieldEvidence(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	const assignment = "{% set task = 'blue' %}{{ task.execute() }}"
	for _, expr := range []string{foldedExpression, "｛｛ 𝐜𝐨𝐥𝐨𝐫() ｝｝", "{{ 𝐜𝐨𝐥𝐨𝐫.get() }}", assignment} {
		for _, mode := range []string{"query", "form", "json", "http"} {
			raw, span := islandRequest(t, mode, expr)
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(prior, sh) {
				t.Fatalf("candidate parity for %s", mode)
			}
			if len(r.Candidates) != 1 || r.Candidates[0].Source != "morpheme.interpolation" || r.Candidates[0].Family != ClassSSTI {
				t.Errorf("%s missing interpolation evidence: %+v", mode, r.Candidates)
			}
			i := bytes.Index(raw, span)
			if !r.Alert || r.Review || !r.Coverage.Complete || sh.WouldBlock() ||
				r.Family != ClassSSTI || !r.Evidence.Localized || i < 0 || r.Evidence.Start != i || r.Evidence.End != i+len(span) ||
				r.Evidence.Decoded != (mode != "json" || expr != assignment) || r.Attribution == string(HTTPAlertMorpheme) && (r.Uncertainty&RequiresFieldContext == 0 ||
				r.ShouldBlock(DetectionPolicy{Source: HTTPRequestRisk, AlertAt: .01, BlockAt: .02})) {
				t.Errorf("%s %q alert=%t review=%t family=%q source=%s evidence=%+v context=%d blocked=%t", mode, expr, r.Alert, r.Review, r.Family, r.Attribution, r.Evidence, r.Uncertainty, sh.WouldBlock())
			}
		}
	}
	// A complete expression in the second field already has independent
	// evidence. Its primary candidate and coordinates must stay local.
	const right = "{{ job.execute() }}"
	for _, left := range []string{"yellow", "{% set job = 'blue' %}"} {
		raw := bulkRequest("application/json", `{"left":"`+left+`","right":"`+right+`"}`)
		_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
		start := bytes.Index(raw, []byte(right))
		if err != nil || !r.Alert || r.Attribution != string(HTTPAlertValue) || r.Family != ClassSSTI || sh.WouldBlock() ||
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
		if err != nil || r.Family == ClassSSTI {
			t.Errorf("unexpected field interpolation %v %+v", err, r)
		}
	}
}

func TestBoundInterpolationRespectsResolution(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = []httpFieldMeta{{component: httpValueOnly}}
	c := &w.context
	c.cues = 1
	c.relationDecision = islandDecision{family: ClassSSTI, end: 33, percentLiteral: true, structural: true, recover: true, contextual: true}
	c.relationAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Location: LocBody}
	v := HTTPRegion{Location: LocBody}
	v.Vector[DimHTTPParamComplete], v.Vector[DimHTTPParamRisk], v.Vector[DimPrimTemplateExpr] = 1, 1, 1
	modify := []func(*HTTPFilterResult, *HTTPRegion){
		func(r *HTTPFilterResult, v *HTTPRegion) { r.BaseAlert = false },
		func(r *HTTPFilterResult, v *HTTPRegion) { r.Review = true },
		func(r *HTTPFilterResult, v *HTTPRegion) { r.PolicyViolation = 1 },
		func(r *HTTPFilterResult, v *HTTPRegion) { r.Incomplete = true },
		func(r *HTTPFilterResult, v *HTTPRegion) { r.Regions.SelectionCapped = true },
		func(r *HTTPFilterResult, v *HTTPRegion) { r.Signals = 1 },
		func(r *HTTPFilterResult, v *HTTPRegion) { r.Resolution |= HTTPResolvedMetadata },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Vector[DimHTTPParamRepeated] = 1 },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Vector[DimHTTPParamContainerConflict] = 1 },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Vector[DimHTTPParamComplete] = 0 },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Vector[DimPrimTemplateExpr] = 0 },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Location = LocHeader },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Identifier = true },
		func(r *HTTPFilterResult, v *HTTPRegion) { v.Index = 1 },
	}
	for i, change := range modify {
		r := HTTPFilterResult{BaseAlert: true, Resolution: HTTPResolvedTemplate}
		r.Regions.Fields = []HTTPRegion{v}
		change(&r, &r.Regions.Fields[0])
		w.confirmTemplateBinding(&r)
		if r.Alert || r.Resolution == 0 || w.views.fields[0].island.end != 0 {
			t.Fatalf("resolved unrelated evidence %d", i)
		}
	}
	r := HTTPFilterResult{BaseAlert: true, Resolution: HTTPResolvedTemplate}
	r.Regions.Fields = []HTTPRegion{v}
	c.cues = 2
	w.confirmTemplateBinding(&r)
	if r.Alert || r.Resolution == 0 {
		t.Fatal("admitted sibling")
	}
	c.cues = 1
	w.confirmTemplateBinding(&r)
	if !r.Alert || r.Resolution != 0 || r.Attribution != c.relationAlert || !w.views.fields[0].island.percentLiteral {
		t.Fatal("missing dynamic template observation")
	}
}

func TestMemberApplicationNeedsContext(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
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
			raw, err := FrameModeBytes(mode, value)
			if err != nil {
				t.Fatal(err)
			}
			_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			start := bytes.Index(raw, []byte(term))
			if err != nil || !reflect.DeepEqual(prior, sh) || !reflect.DeepEqual(r.DetectionResult, p) ||
				!r.Alert || r.Family != ClassSSTI || r.Uncertainty&RequiresFieldContext == 0 || sh.WouldBlock() ||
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
			_, _, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
			if err != nil || r.Attribution == string(HTTPAlertMorpheme) && r.Family == ClassSSTI ||
				len(r.Candidates) > 0 && r.Candidates[0].Source == "morpheme.interpolation" {
				t.Errorf("borrowed field role %v %+v", err, r.Evidence)
			}
		}
	}
	var o islandObserver
	for _, s := range []string{
		"new Palette().render('blue')", "old Palette().evaluate('blue')",
		"new Widget().execute(color: 'blue')", "new Widget().execute('blue')",
		"['blue','gray'].list().first", "['blue'].execute()",
		"new Widget().execute(command: '')", "new Palette().evaluate('blue') extra",
	} {
		if d := (*familyTrace)(nil).applicationDecision(o.read([]byte(s), morpheme.ModePayload)); d.recover {
			t.Errorf("accepted application %q", s)
		}
	}
}
