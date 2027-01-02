//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestServiceObservationNeedsSoleIntactField(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = make([]httpFieldMeta, 1)
	m := &w.views.fields[0]
	m.component = httpValueOnly
	m.keepIsland(islandDecision{family: ClassSSRF, contextual: true, end: 20})
	m.island.service, m.island.explanation = true, true
	region := HTTPRegion{Index: 0, Location: LocBody}
	region.Vector[DimPrimSSRFNetScheme] = 1
	for _, vary := range []func(*HTTPDetection, *HTTPRegion){
		func(r *HTTPDetection, v *HTTPRegion) { r.BaseAlert = false },
		func(r *HTTPDetection, v *HTTPRegion) { r.Incomplete = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.Regions.SelectionCapped = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.PolicyViolation = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimPrimSSRFNetScheme] = 0 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamRepeated] = 1 },
		func(r *HTTPDetection, v *HTTPRegion) {
			v.Vector[DimHTTPParamRole] = float32(HTTPRoleCredential) / float32(HTTPRoleMetadata)
		},
		func(r *HTTPDetection, v *HTTPRegion) { v.Location = LocHeader },
		func(r *HTTPDetection, v *HTTPRegion) { v.Index = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Identifier = true },
	} {
		var r HTTPDetection
		r.BaseAlert, r.Review = true, true
		r.Regions.Fields = []HTTPRegion{region}
		vary(&r, &r.Regions.Fields[0])
		w.confirmReviewedField(&r, 0)
		if r.Alert || !r.Review || !m.island.explanation {
			t.Fatal("unrelated or protected review was lost")
		}
	}
	var r HTTPDetection
	r.BaseAlert, r.Review = true, true
	r.Regions.Fields = []HTTPRegion{region}
	w.confirmReviewedField(&r, 0)
	if !r.Alert || r.Review || r.Outcome != HTTPReviewAlerted || m.island.explanation || r.Attribution.Source != HTTPAlertMorpheme {
		t.Fatal("intact service observation lost")
	}
}
