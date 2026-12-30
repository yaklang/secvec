package secvec

import (
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestHTTPParamEmbedding(t *testing.T) {
	req := []byte("POST /login/123?next=%2Fhome&page=1&page=big HTTP/1.1\r\nUser-Agent: Example/1\r\nCookie: sid=abc\r\nContent-Type: application/json\r\n\r\n" + `{"left":{"id":42},"right":{"id":"ok"},"password":"example"}`)
	resp := []byte("HTTP/1.1 500 Error\r\n\r\nExample response")
	fd, views := DissectHTTPParamsInto(req, resp, nil)
	legacy := DissectHTTP(req, resp, FlowMeta{})
	if !reflect.DeepEqual(legacy, *fd) || len(fd.Params) != len(views) || len(views) != 9 {
		t.Fatalf("legacy dissection or ordering changed (%d)", len(views))
	}
	if !slices.Equal(views, EmbedHTTPParams2x(req)) {
		t.Fatal("response influenced request vectors")
	}
	var parents [][]float32
	for i := range views {
		v, p := &views[i], &fd.Params[i]
		assertFloat32SliceExactBits(t, "payload prefix", p.Vec2x[:88], v[:88])
		if !slices.Equal(p.Vec[:], v[:64]) || v[DimHTTPParamPresent] != 1 || v[DimHTTPParamPath+locationIndex(p.Location)] != 1 {
			t.Fatal("prefix/location mismatch")
		}
		total := float32(0)
		for _, x := range v[DimHTTPParamPath:DimHTTPParamRole] {
			total += x
		}
		if total != 1 {
			t.Fatal("expected one location per field")
		}
		for j, x := range v[88:] {
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) || x > 1 || x < -1 || j < 32 && x < 0 {
				t.Fatalf("invalid feature [%d]=%g", j+88, x)
			}
		}
		switch p.Name {
		case "page":
			if v.Role() != HTTPRoleNumber || v[DimHTTPParamRepeated] != 1 || v[DimHTTPParamRepeatedTypeConflict] != 1 {
				t.Fatal("duplicate query keys not grouped")
			}
		case "next":
			if v.Role() != HTTPRoleURL || v[DimHTTPParamDecodeDepth] == 0 || v[DimHTTPParamEncodingFit] != 1 {
				t.Fatalf("URL decode stats %v", v[94:104])
			}
		case "id":
			if v[DimHTTPParamRepeated] != 0 || v[DimHTTPParamDepth] != 0.25 {
				t.Fatal("different parents collapsed")
			}
			parents = append(parents, v[DimHTTPParamSketchStart:])
		case "password":
			if v.Role() != HTTPRoleCredential || v[DimHTTPParamRouteFit] <= 0 {
				t.Fatal("missing login context")
			}
		}
	}
	if len(parents) != 2 || slices.Equal(parents[0], parents[1]) {
		t.Fatal("missing JSON parent sketch")
	}
	withPureGoRagelEngine(getRulesEngine(), func() {
		_, pure := DissectHTTPParamsInto(req, resp, nil)
		for i := range views {
			assertFloat32SliceExactBits(t, "HTTP parameter", views[i][:], pure[i][:])
		}
	})
}

func TestQueryProjectionFollowsExactField(t *testing.T) {
	for _, loc := range []ParamLocation{LocQuery, LocBody} {
		for _, tail := range []string{"", "&next=" + strings.Repeat("x", 80)} {
			for _, form := range []string{"a=%7b%22onpanel=word", "b=%257b%2522label%253dword", strings.Repeat("Ab0x", 6) + "AZ=="} {
				b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
				b.init()
				extractPairs([]byte(form+tail), nil, "", loc, b, 24, false, &assignmentRecord{})
				m := b.views.fields[0]
				if m.eventCandidate || m.boundEvent || m.observed != 0 {
					t.Fatalf("partial evidence on %s %+v", form, m)
				}
			}
		}
	}
}
