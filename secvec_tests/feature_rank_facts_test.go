//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

func TestRankInputsRetainOwnership(t *testing.T) {
	model, err := sv.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(sv.HTTPRegionWorkspace)
	defer w.Close()
	type want struct {
		active          bool
		index           int
		joint, original sv.HTTPJointVector
		profile         [88]float32
		wire            [128]float32
		structure       sv.StructureProjection
	}
	var tail strings.Builder
	for n := 0; n < 45; n++ {
		fmt.Fprintf(&tail, "&item%d=green+sky+%d", n, n)
	}
	raw := []byte("GET /list?first=blue%20sky&empty=&n=5" + tail.String() + "&last=city%2Bname HTTP/1.1\r\nHost: example.invalid\r\nCookie: theme=light; lang=zh\r\n\r\n")
	var empty sv.HTTPInspectionFacts
	if _, ok := empty.Structure(0); ok {
		t.Fatal("unexpected observation on empty result")
	}
	if err := w.SetStructureOptions(sv.JointRankStructure()); err != nil {
		t.Fatal(err)
	}
	r, obs, err := model.InspectFactsInto(raw, cfg, nil, w)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	ref := make([]want, len(r.Regions.Fields))
	for j, x := range r.Regions.Fields {
		b := &ref[j]
		b.index = x.Index
		p, ok := w.RegionStructure(j)
		b.active = ok
		if !ok {
			continue
		}
		count++
		b.structure = p
		b.wire, b.profile = p.FieldRankVectors(&x.Vector)
		if !b.joint.Project(&x.Vector, &p) {
			t.Fatal("joint unavailable")
		}
		b.original = b.joint
		if !b.original.UseOriginal(&p) {
			t.Fatal("original unavailable")
		}
	}
	if count == 0 || r.Regions.Deselected == 0 {
		t.Fatalf("expected observed fields and eviction pressure, got %d and %d", count, r.Regions.Deselected)
	}
	f := obs.Capture()
	clear(raw)
	_, _, err = model.InspectFactsInto([]byte("GET /alternate?m=warm%20weather HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Structure(-1); ok {
		t.Fatal("negative index")
	}
	if _, ok := f.Structure(f.FieldCount()); ok {
		t.Fatal("invalid index")
	}
	for j := len(ref) - 1; j >= 0; j-- {
		b := &ref[j]
		a, ok := f.Structure(j)
		if b.active != ok {
			t.Fatalf("rank %d presence want %v got %v", j, b.active, ok)
		}
		var out sv.HTTPRankProjection
		if !ok {
			out.Joint[1] = 2
			if f.ProjectRankInto(j, &out) || out.Joint[1] != 2 {
				t.Fatal("unavailable observations modified destination")
			}
			continue
		}
		var p sv.StructureProjection
		if !a.ProjectInto(&p) || p.Vector != b.structure.Vector || p.Field != b.structure.Field || p.Sequence != b.structure.Sequence ||
			p.SQLRoles != b.structure.SQLRoles || p.Markup != b.structure.Markup || p.Inner.Vector != b.structure.Inner.Vector {
			t.Fatalf("structure changed at rank %d", j)
		}
		if !f.ProjectRankInto(j, &out) || out.Index != b.index || out.Rank != j+1 ||
			out.Wire != b.wire || out.Profile != b.profile || out.Hypothesis != p.FieldIsHypothesis() || out.Limited != p.Limited() {
			t.Fatalf("rank record %d", j)
		}
		for k := range out.Joint {
			if math.Float32bits(out.Joint[k]) != math.Float32bits(b.joint[k]) || math.Float32bits(out.Original[k]) != math.Float32bits(b.original[k]) {
				t.Fatalf("rank %d joint D%d", j, k)
			}
		}
	}
	// Fields from a plan without relation subscribers may still export
	// structural facts. They cannot claim a complete joint vector.
	if err := w.SetStructureOptions(sv.FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	_, field, err := model.InspectFactsInto([]byte("GET /note?title=blue%20sky HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := field.Structure(0); !ok {
		t.Fatal("missing field profile")
	}
	if field.ProjectRankInto(0, new(sv.HTTPRankProjection)) {
		t.Fatal("unsubscribed relation blocks were synthesized")
	}
	if err := w.SetStructureOptions(sv.HTTPStructureOptions{}); err != nil {
		t.Fatal(err)
	}
	_, off, err := model.InspectFactsInto([]byte("GET /note?title=gray%20sky HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := off.Structure(0); ok {
		t.Fatal("observer state survived disable")
	}
}
