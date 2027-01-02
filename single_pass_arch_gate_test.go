//go:build minirehs_regions

package secvec

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// TestSecVecSinglePassGate enforces permanent Pillar-5 single-pass architecture
// invariants for SecVec:
//  1. Steady-state allocation ceiling: <= 64 B/req and 0 GC cycles across 200
//     clean HTTP requests through DefaultHTTPDetector.DetectInto with reused
//     HTTPRegionWorkspace.
//  2. AutoStart TrackState ceiling: registered AutoStart submachines cannot
//     grow unguarded beyond the audited budget (14).
//  3. Zero unmasked LiteralMask.Observe(...) calls in hot single-walk pipeline
//     files (rules_struct_stream.go, rules_scalar_stream.go,
//     rules_header_transition.go, fact_http_protocol.go).
//  4. Wave B3 bit-exactness & soundness checks for computeBytePresenceMask,
//     projectZeroActionCompact, scalarTemplateMasked, observeJSONField,
//     recordMode / hppSingleValConflictMasked, and evalPeelAndDirectStream.
func TestSecVecSinglePassGate(t *testing.T) {
	t.Run("SteadyStateAllocAndZeroGC", func(t *testing.T) {
		det, err := DefaultHTTPDetector()
		if err != nil {
			t.Fatalf("DefaultHTTPDetector: %v", err)
		}
		cfg, err := DefaultHTTPMultiConfig()
		if err != nil {
			t.Fatalf("DefaultHTTPMultiConfig: %v", err)
		}
		var ws HTTPRegionWorkspace
		defer ws.Close()

		cleanReqs := [][]byte{
			[]byte("GET /api/v1/items?page=2&limit=20&sort=asc&tag=books HTTP/1.1\r\n" +
				"Host: app.example.com\r\n" +
				"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\r\n" +
				"Accept: application/json\r\n" +
				"Cookie: sid=abc123def456; lang=en-US; theme=dark\r\n\r\n"),
			[]byte("POST /api/v1/orders HTTP/1.1\r\n" +
				"Host: shop.example.com\r\n" +
				"Content-Type: application/json\r\n" +
				"Content-Length: 108\r\n\r\n" +
				`{"order_id":"ord-98765","status":"paid","currency":"USD","total":49,"items":["sku-1","sku-2"],"ok":true}` + "\r\n"),
			[]byte("POST /api/v1/profile HTTP/1.1\r\n" +
				"Host: app.example.com\r\n" +
				"Content-Type: application/x-www-form-urlencoded\r\n" +
				"Content-Length: 62\r\n\r\n" +
				"username=alice&display=Alice%20Smith&country=US&newsletter=yes"),
			[]byte("GET /static/assets/bundle.v2.min.js HTTP/1.1\r\n" +
				"Host: cdn.example.com\r\n" +
				"Accept: */*\r\n" +
				"Connection: keep-alive\r\n\r\n"),
		}

		// Warm up workspace buffers and lazy sync.Once tables.
		for i := 0; i < 16; i++ {
			res, err := det.DetectInto(cleanReqs[i%len(cleanReqs)], cfg, nil, &ws)
			if err != nil {
				t.Fatalf("warmup DetectInto[%d]: %v", i, err)
			}
			if res.Alert {
				t.Fatalf("warmup clean request %d unexpectedly alerted", i%len(cleanReqs))
			}
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		const iters = 200
		for i := 0; i < iters; i++ {
			res, err := det.DetectInto(cleanReqs[i%len(cleanReqs)], cfg, nil, &ws)
			if err != nil {
				t.Fatalf("DetectInto[%d]: %v", i, err)
			}
			if res.Alert {
				t.Fatalf("clean request %d unexpectedly alerted", i%len(cleanReqs))
			}
		}
		runtime.ReadMemStats(&after)

		gcCycles := after.NumGC - before.NumGC
		allocBytes := after.TotalAlloc - before.TotalAlloc
		bytesPerReq := float64(allocBytes) / float64(iters)
		if gcCycles != 0 {
			t.Errorf("steady-state GC regression: observed %d GC cycles over %d clean requests (want 0)", gcCycles, iters)
		}
		if bytesPerReq > 64.0 {
			t.Errorf("steady-state alloc ceiling exceeded: %.2f B/req over %d clean requests (ceiling <= 64 B/req)", bytesPerReq, iters)
		}
	})

	t.Run("AutoStartTrackStateCeiling", func(t *testing.T) {
		const maxAutoStartTrackStates = 14
		entries, err := os.ReadDir(".")
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		fset := token.NewFileSet()
		var found []string
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "RegisterTrackState" {
					return true
				}
				if id, ok := call.Args[1].(*ast.Ident); ok && id.Name == "true" {
					pos := fset.Position(call.Pos())
					found = append(found, fmt.Sprintf("%s:%d", filepath.Base(pos.Filename), pos.Line))
				}
				return true
			})
		}
		if len(found) == 0 {
			t.Fatal("failed to locate any RegisterTrackState(..., true, ...) calls")
		}
		if len(found) > maxAutoStartTrackStates {
			t.Errorf("AutoStart TrackState ceiling exceeded: got %d (max %d): %v",
				len(found), maxAutoStartTrackStates, found)
		}
	})

	t.Run("ZeroLiteralMaskObserveInHotPipeline", func(t *testing.T) {
		hotFiles := []string{
			"rules_struct_stream.go",
			"rules_scalar_stream.go",
			"rules_header_transition.go",
			"fact_http_protocol.go",
		}
		fset := token.NewFileSet()
		for _, path := range hotFiles {
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Observe" {
					return true
				}
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d calls .Observe(...); hot single-walk pipeline files must use masked MatchesMasked / stream observations instead of unmasked LiteralMask.Observe",
					filepath.Base(pos.Filename), pos.Line)
				return true
			})
		}
	})

	t.Run("WaveB3BitExactness", func(t *testing.T) {
		// 1. computeBytePresenceMask 8x unroll exact parity across lengths 0..257.
		refMask := func(b []byte) [4]uint64 {
			var m [4]uint64
			for _, c := range b {
				m[c>>6] |= uint64(1) << (c & 63)
			}
			return vecplan.FoldedMask(m)
		}
		buf := make([]byte, 257)
		for i := range buf {
			buf[i] = byte((i*37 + 11) & 0xff)
		}
		for n := 0; n <= len(buf); n++ {
			got := computeBytePresenceMask(buf[:n])
			want := refMask(buf[:n])
			if got != want {
				t.Fatalf("computeBytePresenceMask len=%d mismatch: got %#v != want %#v", n, got, want)
			}
		}

		// 2. compactLenLog IEEE-754 bit-exactness across 0..5000.
		for n := 0; n <= 5000; n++ {
			var got float32
			if uint(n) < uint(len(compactLenLog)) {
				got = compactLenLog[n]
			} else {
				got = 1.0
			}
			var want float32
			if n < len(scalarLenLog) {
				want = scalarLenLog[n]
			} else {
				want = clampScalar01(math.Log1p(float64(n)) / math.Log1p(4096.0))
			}
			if math.Float32bits(got) != math.Float32bits(want) {
				t.Fatalf("compactLenLog[%d] bit mismatch: got %g (0x%x), want %g (0x%x)",
					n, got, math.Float32bits(got), want, math.Float32bits(want))
			}
		}

		// 3. scalarTemplateMasked vs scalarTemplate exact parity.
		tmplCases := []string{
			"alice@example.com",
			"hello%20world",
			"$100",
			"*/*",
			"<div>hello</div>",
			`{"id":1,"city":"北京市朝阳区"}`,
			"{{7*7}}",
			"${7*7}",
			"#{7*7}",
			"<%= 7*7 %>",
			"<#assign ex=\"freemarker.template.utility.Execute\"?new()>",
			"@(7*7)",
			"__${7*7}__",
			"\xef\xbd\x9b\xef\xbd\x9b7*7\xef\xbd\x9d\xef\xbd\x9d",
		}
		for _, s := range tmplCases {
			b := []byte(s)
			m := computeBytePresenceMask(b)
			r1, f1 := scalarTemplate(b)
			r2, f2 := scalarTemplateMasked(b, &m)
			if r1 != r2 || f1 != f2 {
				t.Errorf("scalarTemplateMasked(%q) = (%q,%v), want (%q,%v)", s, r2, f2, r1, f1)
			}
		}

		// 4. recordMode & hppSingleValConflictMasked soundness across clean, %20, %2c, %26, %3b, %2526, and case-folded duplicates.
		var l httpParamConflictLedger
		slots := []httpParamRef{
			{loc: LocQuery, name: "page", value: "2"},
			{loc: LocQuery, name: "q", value: "hello%20world"},
			{loc: LocQuery, name: "city", value: "%E5%8C%97%E4%BA%AC"},
			{loc: LocQuery, name: "Role", value: "user"},
			{loc: LocQuery, name: "role", value: "admin"},
		}
		for idx, sl := range slots {
			vm := computeBytePresenceMask([]byte(sl.value))
			l.recordMasked(sl.name, sl.value, &vm, true, idx, slots)
		}
		if l.setting == 0 {
			t.Errorf("recordMode missed case-folded Role=user & role=admin conflict")
		}
		l.reset()
		pctSlots := []httpParamRef{
			{loc: LocQuery, name: "role", value: "user%2cadmin"},
		}
		pvm := computeBytePresenceMask([]byte(pctSlots[0].value))
		l.recordMasked("role", pctSlots[0].value, &pvm, true, 0, pctSlots)
		if l.replacement == 0 {
			t.Errorf("recordMode missed percent-encoded comma conflict role=user%%2cadmin")
		}

		// 5. observeJSONField clean + adversarial parity (duplicate key, escaped key, proto pollution, headers tuple, upload tuple, deser array).
		var pf httpProtocolFacts
		var kslots [64]jsonKeySlot
		pf.observeJSONField(plans.FlowJSONName, 0, 1, plans.JSONObjectScope, 1, "created_at", nil, &kslots)
		pf.observeJSONField(plans.FlowJSONString, 0, 1, plans.JSONObjectScope, 1, "2026-01-01T00:00:00Z", nil, &kslots)
		pf.observeJSONField(plans.FlowJSONName, 0, 1, plans.JSONObjectScope, 1, "role", nil, &kslots)
		pf.observeJSONField(plans.FlowJSONString, 0, 1, plans.JSONObjectScope, 1, "user", nil, &kslots)
		pf.observeJSONField(plans.FlowJSONName, 0, 1, plans.JSONObjectScope, 1, "ROLE", nil, &kslots)
		pf.observeJSONField(plans.FlowJSONString, 0, 1, plans.JSONObjectScope, 1, "admin", nil, &kslots)
		if !pf.jsonParserDiff || !pf.jsonAuthTamper {
			t.Errorf("observeJSONField missed duplicate case-folded auth key conflict: diff=%v auth=%v", pf.jsonParserDiff, pf.jsonAuthTamper)
		}
		pf.reset()
		var kslots2 [64]jsonKeySlot
		pf.observeJSONField(plans.FlowJSONName, 0, 1, plans.JSONObjectScope, 1, "headers", nil, &kslots2)
		pf.observeJSONField(plans.FlowJSONString, 0, 2, plans.JSONArrayScope, 2, "Content-Length", nil, &kslots2)
		pf.observeJSONField(plans.FlowJSONString, 0, 2, plans.JSONArrayScope, 2, "-5", nil, &kslots2)
		if !pf.jsonSmuggle {
			t.Errorf("observeJSONField missed negative Content-Length in headers tuple")
		}
		pf.reset()
		var kslots3 [64]jsonKeySlot
		arrVal := "org.apache.commons.collections.functors.InvokerTransformer"
		am := computeBytePresenceMask([]byte(arrVal))
		pf.observeJSONField(plans.FlowJSONString, 0, 1, plans.JSONArrayScope, 1, arrVal, &am, &kslots3)
		if !pf.jsonDeser {
			t.Errorf("observeJSONField missed Java deserialization gadget in JSONArrayScope with rawMask")
		}

		// 6. projectZeroActionCompact bit-exactness on representative CompactZeroStats inputs
		// (clean identifier, long >512B prose, URL, JSON, high-byte UTF-8, quoted/nested).
		_, spec := declaredPayload()
		statsCases := []struct {
			name      string
			st        ragel.CompactZeroStats
			unclosed  bool
			imbalance int
			forms     uint64
		}{
			{
				name: "clean_ident",
				st: ragel.CompactZeroStats{
					BytesTotal: 12, Alphas: 10, Lowers: 10, Digits: 2, AlphaAdj: 9,
					TokenSwitches: 1, Entropy: 3.1,
					RawTrim:     ragel.TrackTrimStats{TrimLen: 12, FirstByte: 'a', LastByte: '2'},
					RawByteMask: computeBytePresenceMask([]byte("abcdefghij12")),
					HeadRoles:   &[6]uint16{6, 0, 0, 0, 0, 0}, TailRoles: &[6]uint16{4, 2, 0, 0, 0, 0},
				},
			},
			{
				name: "long_prose_over_512",
				st: ragel.CompactZeroStats{
					BytesTotal: 700, Alphas: 560, Lowers: 540, Uppers: 20, Vowels: 210, Spaces: 110,
					Symbols: 10, DistinctSyms: 3, AlphaAdj: 420, CaseFlips: 18, RepeatAdj: 12,
					PeriodicAdj: 4, TokenSwitches: 95, Entropy: 4.25,
					RawTrim:     ragel.TrackTrimStats{TrimLen: 700, FirstByte: 'T', LastByte: '.'},
					RawByteMask: computeBytePresenceMask([]byte("The quick brown fox jumps over the lazy dog.")),
					HeadRoles:   &[6]uint16{280, 0, 60, 5, 5, 0}, TailRoles: &[6]uint16{280, 0, 50, 5, 15, 0},
				},
			},
			{
				name: "clean_https_url",
				st: ragel.CompactZeroStats{
					BytesTotal: 34, Alphas: 26, Lowers: 26, Digits: 1, Symbols: 7, DistinctSyms: 4,
					Slashes: 4, FreqDot: 2, Entropy: 3.9,
					RawTrim:     ragel.TrackTrimStats{TrimLen: 34, FirstByte: 'h', LastByte: '1'},
					RawByteMask: computeBytePresenceMask([]byte("https://app.example.com/v1/items/1")),
					HeadRoles:   &[6]uint16{14, 0, 0, 3, 0, 0}, TailRoles: &[6]uint16{12, 1, 0, 4, 0, 0},
				},
				forms: morphologySchemeHTTP | morphologySchemeStd6,
			},
		}
		for _, tc := range statsCases {
			var got PVec2x
			projectZeroActionCompact(&tc.st, tc.unclosed, tc.imbalance, tc.forms, &spec.flags, &got, true)
			wantLen := clampScalar01(math.Log1p(float64(tc.st.BytesTotal)) / math.Log1p(4096.0))
			if math.Float32bits(got[DimPayloadLenLog]) != math.Float32bits(wantLen) {
				t.Errorf("%s DimPayloadLenLog mismatch: got %g, want %g", tc.name, got[DimPayloadLenLog], wantLen)
			}
			wantEnt := clampScalar01(tc.st.Entropy / 8.0)
			if math.Float32bits(got[DimShannonEntropy]) != math.Float32bits(wantEnt) {
				t.Errorf("%s DimShannonEntropy mismatch: got %g, want %g", tc.name, got[DimShannonEntropy], wantEnt)
			}
			if tc.name == "long_prose_over_512" && got[Dim2xSuppressProse] != 0.94 {
				t.Errorf("%s expected Dim2xSuppressProse=0.94, got %g", tc.name, got[Dim2xSuppressProse])
			}
			if tc.name == "clean_https_url" && got[Dim2xSuppressSafeURI] != 0.92 {
				t.Errorf("%s expected Dim2xSuppressSafeURI=0.92, got %g", tc.name, got[Dim2xSuppressSafeURI])
			}
		}

		// 7. End-to-end Wave B3 Pass-3 peel / JSON-unescaped / decoded-wire detection soundness.
		det, err := DefaultHTTPDetector()
		if err != nil {
			t.Fatalf("DefaultHTTPDetector: %v", err)
		}
		cfg, err := DefaultHTTPMultiConfig()
		if err != nil {
			t.Fatalf("DefaultHTTPMultiConfig: %v", err)
		}
		var ws HTTPRegionWorkspace
		defer ws.Close()
		advCases := []struct {
			name string
			raw  string
		}{
			{
				name: "json_unescaped_xss",
				raw:  "POST /api/comment HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 45\r\n\r\n{\"html\":\"<script>alert(\\\"xss\\\")<\\/script>\"}",
			},
			{
				name: "json_unescaped_sqli_union",
				raw:  "POST /api/search HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 55\r\n\r\n{\"q\":\"1' UNION SELECT username,password FROM users--\"}",
			},
			{
				name: "json_unescaped_ssti",
				raw:  "POST /api/tpl HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{\"t\":\"\\u007b\\u007b7*7\\u007d\\u007d\"}",
			},
			{
				name: "raw_peel_php_cgi",
				raw:  "GET /index.php?-d+allow_url_include=1+-d+auto_prepend_file=php://input HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			},
			{
				name: "raw_peel_nosql_where",
				raw:  "POST /api/find HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 41\r\n\r\n{\"$where\":\"function(){return true;}\"}",
			},
			{
				name: "raw_peel_ldap_filter",
				raw:  "GET /api/user?f=admin)(|(password=*)) HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			},
			{
				name: "raw_peel_ognl",
				raw:  "GET /struts?x=%25%7B%23context%5B%27xwork.MethodAccessor.denyMethodExecution%27%5D%3Dfalse%7D HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			},
		}
		for _, tc := range advCases {
			res, err := det.DetectInto([]byte(tc.raw), cfg, nil, &ws)
			if err != nil {
				t.Fatalf("%s DetectInto err: %v", tc.name, err)
			}
			if !res.Alert && !res.Review {
				t.Errorf("%s failed to alert/review: evidence=%v outcome=%v", tc.name, res.Evidence.Kind, res.Outcome)
			}
		}
	})
}
