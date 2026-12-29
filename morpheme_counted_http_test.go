//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestCountedReviewOwnership(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = []httpFieldMeta{{component: httpValueOnly, benignSerialized: true}, {component: httpValueOnly, benignSerialized: true}}
	m := &w.views.fields[0]
	m.keepIsland(islandDecision{family: ClassDeserialization, contextual: true, structural: true, end: 41})
	m.island.explanation = true
	var r HTTPDetection
	r.Review, r.BaseAlert = true, true
	r.Regions.Fields = []HTTPRegion{{Index: 0, Location: LocQuery}}
	v := &r.Regions.Fields[0]
	v.Vector[DimHTTPParamComplete] = 1
	w.confirmReviewedField(&r, 0)
	v.Index = 1
	w.confirmFieldEvidence(&r, 0, true)
	v.Index = 0
	v.Vector[DimHTTPParamRepeated] = 1
	w.confirmFieldEvidence(&r, 0, true)
	v.Vector[DimHTTPParamRepeated] = 0
	r.Incomplete = true
	w.confirmFieldEvidence(&r, 0, true)
	if !r.Review || r.Alert || !m.island.explanation {
		t.Fatal("unrelated or incomplete review was overridden")
	}
	r.Incomplete = false
	w.confirmFieldEvidence(&r, 0, true)
	if !r.Alert || r.Review || r.Outcome != HTTPReviewAlerted || m.island.explanation {
		t.Fatal("lost complete serialized field")
	}
}
