package secvec

import (
	"bytes"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func TestProjectedPathProtocolParity(t *testing.T) {
	protocol := argumentContractProtocol(t)
	ids := protocol.declarations.pathFlags
	cases := []string{"/", "/sso/logo.PNG", "/admin/settings/export.csv", "/metrics", "/assets/profile", "/RPC/mfa", "/uploads/", "/dist/app.woff2/", "/a/.WELL-known/other/.Well-known", "/a/.well-knownx/..", "//catalog//item", "/index.jsp"}
	for _, n := range []int{255, 256, 257} {
		for _, pattern := range []string{".env", "/.well-known", "web.config", ".tfvars.json"} {
			cases = append(cases, strings.Repeat("x", n-len(pattern))+pattern+"x")
		}
	}
	for _, s := range cases {
		b := []byte(s)
		path := argumentContractPath(t, b, nil)
		ua := []byte("client")
		// Independent closed program and segmented, source-free projection.
		ref, work := protocol.batch(t, [4][]byte{b, ua})
		want := ref[0]
		var got httpProtocolFlags
		projected := httpPathProjection{facts: path.facts}
		projected.protocol(&got, &ids)
		if work.Scanned != 2 || work.Batches != 1 || work.Bytes != path.facts.Bytes+len(ua) || ref[1] == nil || *ref[1] != protocol.single(t, ua) {
			t.Fatalf("accounting mismatch %+v, path bytes %d", work, path.facts.Bytes)
		}
		for _, id := range []ragel.FlagID{ids.staticExt, ids.authLogin, ids.bulkExport, ids.upload, ids.webhookRPC, ids.admin, ids.debugProbe, ids.debugMetrics, ids.commentGap, ids.sensitive} {
			if want.HasFlag(id) != got.HasFlag(id) {
				t.Fatalf("flag %d differs at length %d", id, len(b))
			}
		}
	}
}

func TestPathProjectionRoleReset(t *testing.T) {
	var cursor ragel.PathBatch
	var worker FlowWorkspace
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
		if err := cursor.Reset(plans.RequestPath()); err != nil {
			t.Fatal(err)
		}
		b := []byte(c.path)
		v := argumentContractPath(t, b, &cursor).facts
		if (v.Exports&(1<<(vecplan.PathUploadContext-1)) != 0) != c.dir || v.Bytes != len(b) {
			t.Fatal(c.path, v)
		}
		wire := []byte("GET " + c.path + " HTTP/1.1\r\n\r\n")
		worker.scratch.batch.regions = &httpRegionBudget{screen: true, maxFields: 64, maxBytes: 8192, decodeBytes: 8192}
		fd := DissectHTTPInto(wire, nil, &worker)
		var slots []string
		for _, f := range fd.Params {
			if f.Location == LocPath {
				slots = append(slots, f.Name)
			}
		}
		var want []string
		if c.idx != -1 {
			want = []string{"path." + strconv.Itoa(c.idx)}
		}
		if !reflect.DeepEqual(slots, want) {
			t.Errorf("path %q fields %v want %v", c.path, slots, want)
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
		data := []byte(tt.in)
		var p httpPathProjection
		var admission argumentPathAdmission
		var r ragel.PathReader
		if err := r.Reset(plans.RequestPath(), 0); err != nil {
			t.Fatal(err)
		}
		var seg ragel.PathSegment
		for i := 0; i < len(data); i++ {
			n, event, err := r.Next(data[i:i+1], false, &seg)
			if event {
				admission.observe(seg)
			}
			if err != nil || n != 1 {
				t.Fatal(i, err)
			}
			p.facts = r.Facts()
			if i+1 < len(data) && admission.pathAdmitted(p.facts, len(data), r.Status()) {
				t.Fatal("accepted partial path")
			}
		}
		if _, event, err := r.Next(nil, true, &seg); event {
			admission.observe(seg)
		} else if err != nil {
			t.Fatal(err)
		}
		p.facts = r.Facts()
		if admission.pathAdmitted(p.facts, len(data), r.Status()) != tt.ok {
			t.Errorf("unexpected projection for %q", tt.in)
		}
	}
}

func TestPathRegionTemplateIsolation(t *testing.T) {
	// Independent expected routes. Extra screen-only fields must not
	// add a dynamic component or alter the ordinary route projection.
	for _, tc := range []struct {
		path, endpoint string
		depth, dynamic int
	}{
		{"/catalog/en+gb+uk/report", "GET /catalog/en+gb+uk/report", 3, 0},
		{"/ABC+/C++/C++Book/1000", "GET /abc+/c++/c++book/{int}", 4, 1},
		{"/aa/使用+手册+语言/42/0ff1100ccaffee00", "GET /aa/使用+手册+语言/{int}/{hex}", 4, 2},
		{"/fs/https%3a//example.invalid/red+blue+green", "GET /fs/{suspect}", 2, 1},
		{"/v2/.well-known/./book+list+more", "GET /v2/.well-known/./book+list+more", 4, 0},
	} {
		wire := []byte("GET " + tc.path + " HTTP/1.1\r\n\r\n")
		for _, screen := range []bool{false, true} {
			_, fd := argumentContractRequest(t, wire, screen)
			d, n := fd.Vec2x[Dim2xHTTPPathDepth], fd.Vec2x[Dim2xHTTPPathDynRatio]
			if !bytes.Equal([]byte(fd.EndpointTemplate), []byte(tc.endpoint)) || d != float32(tc.depth)/8 || n != float32(tc.dynamic)/float32(tc.depth) {
				t.Errorf("path %q screen=%t template=%q depth=%g dynamic=%g", tc.path, screen, fd.EndpointTemplate, d, n)
			}
		}
	}
}

func TestWirePathLiteralViews(t *testing.T) {
	builder := ragel.NewBuilder()
	if err := declareArgumentPath(builder); err != nil {
		t.Fatal(err)
	}
	p, err := builder.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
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
		raw := []byte(tc.path)
		var proof argumentPathTerms
		delivered := 0
		if err := scanner.BeginOptionsOutputs(0, ragel.StreamOptions{SkipLegacyMaterialize: true}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			mask := vecplan.WholePathMask()
			raw, ok := (ragel.ViewSpec{Kind: ragel.ViewRaw}).Terms(o, mask)
			proof = argumentPathTerms{raw: raw[0], rawKnown: ok, length: o.Width()}
			if proof.wantsPercent() {
				decoded, known := (ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: argumentPathDecoder, MaxBytes: argumentPathDecodeLimit}).Terms(o, mask)
				proof.decoded, proof.decodedKnown = decoded[0], known
			}
			delivered++
		}); err != nil {
			t.Fatal(err)
		}
		if ok, err := scanner.Push(0, raw); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if st, err := scanner.Finish(); err != nil || delivered != 1 || st.Bytes != len(raw) {
			t.Fatal(err, st)
		}
		got, known := proof.wirePathEvidence(v)
		if !known || got != tc.want {
			t.Errorf("length %d known=%t got kind %d want %d method=%q status=%d mask=%+v", len(raw), known, got, tc.want, v.Method, v.Status, proof)
		}
	}
}
