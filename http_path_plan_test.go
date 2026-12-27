package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

func TestProjectedPathProtocolParity(t *testing.T) {
	h := getRulesEngine().http()
	ids := h.pathFlags
	var ref, selective requestScan
	defer func() {
		if ref.scratch != nil {
			ref.scratch.Close()
		}
		if selective.scratch != nil {
			selective.scratch.Close()
		}
	}()
	cases := []string{"/", "/sso/logo.PNG", "/admin/settings/export.csv", "/metrics", "/assets/profile", "/RPC/mfa", "/uploads/", "/dist/app.woff2/", "/a/.WELL-known/other/.Well-known", "/a/.well-knownx/..", "//catalog//item", "/index.jsp"}
	for _, n := range []int{255, 256, 257} {
		for _, pattern := range []string{".env", "/.well-known", "web.config", ".tfvars.json"} {
			cases = append(cases, strings.Repeat("x", n-len(pattern))+pattern+"x")
		}
	}
	for _, s := range cases {
		b := []byte(s)
		var p httpParamBatch
		normalizePathInto(b, b, s, nil, &p)
		var st, rt HTTPScanStats
		ua := []byte("client")
		want, _, _, _ := ref.scan(b, ua, nil, nil, &rt)
		got, _, _, _ := selective.projected(&p.wireIntegrity.path, ua, nil, nil, &st)
		if rt != st {
			t.Fatalf("accounting mismatch %+v %+v", rt, st)
		}
		for _, id := range []ragel.FlagID{ids.staticExt, ids.authLogin, ids.bulkExport, ids.upload, ids.webhookRPC, ids.admin, ids.debugProbe, ids.debugMetrics, ids.commentGap, ids.sensitive} {
			if want.HasFlag(id) != got.HasFlag(id) {
				t.Fatalf("flag %d differs at length %d", id, len(b))
			}
		}
	}
}

func TestPathProjectionRoleReset(t *testing.T) {
	p := httpParamBatch{regions: &httpRegionBudget{screen: true}}
	for _, c := range []struct {
		path string
		dir  bool
		idx  int
	}{
		{"//files//tmp/123/", true, 3},
		{"/tmp/123", false, 1},
		{"/upload", false, -1},
		{"/uploads/", true, -1},
		{"/files/list/42", false, 2},
		{"/x//https%3a//example.test/a/b", false, 2},
		{"/", false, -1},
	} {
		p.init()
		p.slots = p.slots[:0]
		b := []byte(c.path)
		normalizePathInto(b, b, c.path, nil, &p)
		v := p.wireIntegrity.path.facts
		if (v.Exports&(1<<(pathUploadContext-1)) != 0) != c.dir || v.Bytes != len(b) {
			t.Fatal(c.path, v)
		}
		if c.idx == -1 {
			if len(p.slots) != 0 {
				t.Fatal(c.path, p.slots)
			}
		} else if len(p.slots) != 1 || p.slots[0].name != pathIndexName(c.idx) {
			t.Fatal(c.path, p.slots)
		}
	}
}

func TestPathAdmissionFromCommittedFacts(t *testing.T) {
	for _, tt := range []struct {
		in string
		ok bool
	}{
		{"/", true}, {"/a_z/42-Z/", true}, {"/a//z", false}, {"//", false}, {"", false}, {"a/", false},
		{"/a.txt", false}, {"/文", false}, {"/a%20b", false},
		{"/" + strings.Repeat("x", 511), true}, {"/" + strings.Repeat("x", 512), false},
	} {
		s := httpWireIntegrityState{reqPath: []byte(tt.in)}
		var r ragel.PathReader
		if err := r.Reset(pathFields, 0); err != nil {
			t.Fatal(err)
		}
		var seg ragel.PathSegment
		for i := 0; i < len(s.reqPath); i++ {
			n, _, err := r.Next(s.reqPath[i:i+1], false, &seg)
			if err != nil || n != 1 {
				t.Fatal(i, err)
			}
			s.path.facts = r.Facts()
			if i+1 < len(s.reqPath) && s.simplePath() {
				t.Fatal("accepted partial path")
			}
		}
		if _, _, err := r.Next(nil, true, &seg); err != nil {
			t.Fatal(err)
		}
		s.path.facts = r.Facts()
		if s.simplePath() != tt.ok {
			t.Errorf("unexpected projection for %q", tt.in)
		}
	}
}
