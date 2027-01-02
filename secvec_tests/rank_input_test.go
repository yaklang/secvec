//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestHTTPRankInputOwnership(t *testing.T) {
	var s secvec.StructureProjection
	for i := 44; i < 48; i++ {
		s.Field[i] = 1
	}
	s.Sequence[92], s.Markup[0], s.SQLRoles[32] = 1, 1, 1
	var v secvec.HTTPRegion
	v.Vector[7] = 0.5
	var j secvec.HTTPJointVector
	if !j.Project(&v.Vector, &s) || j[7] != 0.5 {
		t.Fatal("lost committed data")
	}
	ref := j
	if j.UseOriginal(nil) || j != ref {
		t.Fatal("corrupt alternative")
	}
	if j.Project(nil, &s) || j != (secvec.HTTPJointVector{}) {
		t.Fatal("stale joint vector")
	}
	var fields *secvec.HTTPFieldRankModel
	var joint *secvec.HTTPJointRankModel
	for _, p := range []*secvec.StructureProjection{nil, &s} {
		if fields.RankField(&v, p).Available || joint.RankField(&v, 1, p).Available {
			t.Fatal("missing model returned a rank")
		}
		if a, b := p.FieldRankVectors(nil); a != ([128]float32{}) || b != ([88]float32{}) {
			t.Fatal("missing observation produced a projection")
		}
	}
	f, err := secvec.DecodeHTTPFieldRankModel(fieldBundle(fieldForest(128, 0, .5), fieldForest(88, 0, .5)))
	if err != nil {
		t.Fatal(err)
	}
	m, err := secvec.DecodeHTTPJointRankModel(jointSet(jointMember(0, 0, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if !f.RankField(&v, &s).Available || !m.RankField(&v, 1, &s).Available {
		t.Fatal("valid control rejected")
	}
	if f.RankField(nil, &s).Available || f.RankField(&v, nil).Available || m.RankField(nil, 1, &s).Available || m.RankField(&v, 1, nil).Available || m.RankField(&v, 0, &s).Available {
		t.Fatal("invalid observation produced a rank")
	}
	v.Identifier = true
	if f.RankField(&v, &s).Available || m.RankField(&v, 1, &s).Available {
		t.Fatal("key ranked as a value")
	}
}
