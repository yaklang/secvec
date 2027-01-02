//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestMemberWriteProtectedReview(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = make([]httpFieldMeta, 1)
	m := &w.views.fields[0]
	m.component = httpValueOnly
	m.keepIsland(islandDecision{family: ClassProtoPollution, contextual: true, end: 20})
	m.island.explanation = true
	v := HTTPRegion{Index: 0, Location: LocBody}
	v.Vector[Dim2xFormatProtoAnomaly], v.Vector[DimHTTPParamComplete] = 1, 1
	for _, change := range []func(*HTTPDetection, *HTTPRegion){
		func(r *HTTPDetection, v *HTTPRegion) { r.BaseAlert = false },
		func(r *HTTPDetection, v *HTTPRegion) { r.PolicyViolation = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { r.Incomplete = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.Regions.SelectionCapped = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.Signals = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamRepeated] = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamContainerConflict] = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamComplete] = 0 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[Dim2xFormatProtoAnomaly] = 0 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Location = LocHeader },
		func(r *HTTPDetection, v *HTTPRegion) { v.Identifier = true },
		func(r *HTTPDetection, v *HTTPRegion) { v.Index = 1 },
	} {
		var r HTTPDetection
		r.BaseAlert, r.Review = true, true
		r.Regions.Fields = []HTTPRegion{v}
		change(&r, &r.Regions.Fields[0])
		w.confirmReviewedField(&r, 0)
		if !r.Review || r.Alert || !m.island.explanation {
			t.Fatal("protected review overwritten")
		}
	}
	var r HTTPDetection
	r.BaseAlert, r.Review = true, true
	r.Regions.Fields = []HTTPRegion{v}
	w.confirmReviewedField(&r, 0)
	if !r.Alert || r.Review || r.Attribution.Source != HTTPAlertMorpheme || m.island.explanation {
		t.Fatal("missing confirmed observation")
	}
}
