package secvec

import (
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPProtocolLanes(t *testing.T) {
	hr := getRulesEngine().http()
	for _, p := range []*ragel.Program{hr.requestProg, hr.respProg, hr.httpWireProg} {
		if p.Info().NumAlwaysOn != 0 {
			t.Fatal("ungated HTTP rule")
		}
	}
	ws := new(FlowWorkspace)
	const path = "/api/v1/orders"
	const ua = "Mozilla/5.0 Chrome/131.0"
	const body = "{\"note\":\"/login\",\"id\":4}"
	const resp = "{\"items\":[1,2]}"
	for _, n := range []int{1, 16, 48} {
		req := []byte("POST " + path + "?" + strings.Repeat("q=12&", n) + " HTTP/1.1\r\nUser-Agent: " + ua + "\r\nCookie: path=/login; user=abc\r\nContent-Type: application/json\r\n\r\n" + body)
		reply := []byte("HTTP/1.1 200 OK\r\n\r\n" + resp)
		fd := DissectHTTPInto(req, reply, ws)
		st := ws.ScanStats()
		if st.InputBytes != len(req)+len(reply) || st.ProtocolCalls != 2 || st.ProtocolRegions != 4 ||
			st.ProtocolBytes != len(path)+len(ua)+len(body)+len(resp) || st.InputFields != len(fd.Params) ||
			st.PayloadBatches != 0 || st.BatchedFields != 0 || st.ScalarFields != 0 ||
			st.ProjectedFields != st.InputFields || st.ProjectedBytes != st.PayloadBytes {
			t.Fatalf("%d keys: stats %+v", n, st)
		}
		if fd.Vec2x[Dim2xHTTPIsAuthLogin] != 0 || fd.Vec2x[Dim2xHTTPBrowserUA] == 0 || fd.Vec2x[Dim2xHTTPRespIsJSON] != 1 {
			t.Fatal("evidence leaked between HTTP regions")
		}
		DissectHTTPParamsInto(req, reply, ws)
		if ws.ScanStats() != st {
			t.Fatal("parameter view triggered extra scans")
		}
	}
	DissectHTTPInto(nil, nil, ws)
	if ws.ScanStats() != (HTTPScanStats{}) {
		t.Fatal("stale counters")
	}
}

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

func TestPairKeyTransitions(t *testing.T) {
	// Compare each prefix against the literal definition, independently
	// of the encoded state or the byte class table.
	check := func(name string) {
		t.Helper()

		var shape httpNameShape
		lower := make([]byte, 0, len(name))
		var suspicious, selectKey bool
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !suspicious {
				switch c {
				case ' ', '\t', '/', '%', '=', '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '\\':
					suspicious = true
				default:
					switch {
					case c >= 'a' && c <= 'z':
						shape += nameLower
					case c >= 'A' && c <= 'Z':
						shape += nameUpper
					case c == '.':
						shape += nameDot
					case c == '_' || c >= '0' && c <= '9':
						shape += nameOther
					}
					if c >= 'A' && c <= 'Z' {
						c += 'a' - 'A'
					}
					lower = append(lower, c)
					s := string(lower)
					selectKey = strings.HasSuffix(s, "select")
					suspicious = selectKey || strings.HasSuffix(s, "..") || strings.HasSuffix(s, "union")
				}
			}
			k := vecplan.FormNames().Inspect([]byte(name[:i+1]))
			if httpNameShape(k.FirstShape) != shape || k.Contains != suspicious || vecplan.FormNames().First(k, columnProjectionWord) != selectKey {
				t.Fatalf("prefix %q, shape=%x suspicious=%v select=%v, got %+v", name[:i+1], shape, suspicious, selectKey, k)
			}
		}
	}
	for _, name := range []string{"seLEct", "UUnion", "sElSEleCt", ".abc..z", "unioNselect", "se%40lect", "xx..select", "local...test", "localSELE.CT"} {
		check(name)
	}
	for i := 0; i < 256; i++ {
		c := string([]byte{byte(i)})
		for _, before := range []string{"", ".", "Unio", "seleC", "profile"} {
			check(before + c + "select")
		}
	}
}

func TestMetadataKeyTransitions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cookie, query bool
	}{
		{"a.bc", true, true}, {"unit_selector", false, false},
		{"r.uniOn", false, false}, {"r.unio", true, true},
		{"a..b", false, false}, {"__proto__", false, false},
		{"org%40group", true, false}, {"org%40g%40h", false, false},
		{"sel%40ect", true, false}, {"org%40Select", false, false},
		{"org%40", false, false}, {"%40group", false, false},
	} {
		c, q := isMetadataKey(tc.name, LocCookie), isMetadataKey(tc.name, LocQuery)
		if c != tc.cookie || q != tc.query {
			t.Errorf("key %q cookie=%t query=%t", tc.name, c, q)
		}
	}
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
