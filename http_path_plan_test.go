package secvec

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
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
		if (v.Exports&(1<<(vecplan.PathUploadContext-1)) != 0) != c.dir || v.Bytes != len(b) {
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
		if err := r.Reset(plans.RequestPath(), 0); err != nil {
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

func TestPathRegionTemplateIsolation(t *testing.T) {
	for _, s := range []string{"/catalog/en+gb+uk/report", "/ABC+/C++/C++Book/1000", "/aa/使用+手册+语言/42/0ff1100ccaffee00", "/fs/https%3a//example.invalid/red+blue+green", "/v2/.well-known/./book+list+more"} {
		p := []byte(s)
		var legacy, screen httpParamBatch
		screen.regions = &httpRegionBudget{screen: true}
		a, d, n := normalizePathInto(p, p, s, nil, &legacy)
		b, e, m := normalizePathInto(p, p, s, nil, &screen)
		if !bytes.Equal(a, b) || d != e || n != m {
			t.Fatalf("template changed: %q %q", a, b)
		}
	}
}

func TestWirePathLiteralViews(t *testing.T) {
	line := []byte("GET / HTTP/1.1")
	var v plans.StartLine
	plans.Start().Line(line, false, &v)
	for _, tc := range []struct {
		path string
		want httpWireAlertKind
	}{
		{"/file.name", wireAlertNone},
		{"/file;edition=1", wireAlertNone},
		{"/file;ROLE=ADMIN", wireAlertHPP},
		{"/file%3Brole%3Dadmin", wireAlertHPP},
		{"/file%253Brole%253Dadmin", wireAlertNone},
		{"/file%00;role=admin", wireAlertSmuggling},
		{"/file%u002F", wireAlertSmuggling},
		{strings.Repeat("x", 1024-len("%3badmin=1")) + "%3badmin=1", wireAlertHPP},
		{strings.Repeat("x", 1025-len("%3badmin=1")) + "%3badmin=1", wireAlertNone},
		{strings.Repeat("x", 1025) + ";admin=1", wireAlertHPP},
	} {
		var b httpParamBatch
		raw := []byte(tc.path)
		normalizePathInto(raw, raw, tc.path, nil, &b)
		if got := inspectOuterRequestLineAndPath(&v, raw, b.wireIntegrity.path.facts.Seen); got != tc.want {
			t.Errorf("length %d got kind %d want %d", len(tc.path), got, tc.want)
		}
	}
}
