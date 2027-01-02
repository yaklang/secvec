//go:build minirehs_regions

package secvec

import (
	"testing"
)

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
