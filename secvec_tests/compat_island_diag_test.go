//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestIsland24LampRegistryAndL1MicroDFA(t *testing.T) {
	if secvec.NumIslandLamps != 24 {
		t.Fatalf("NumIslandLamps=%d, want 24", secvec.NumIslandLamps)
	}
	seen := make(map[string]bool, 24)
	for id := secvec.LampID(0); id < secvec.NumIslandLamps; id++ {
		name := id.String()
		if !strings.HasPrefix(name, "Lamp") || seen[name] {
			t.Fatalf("invalid or duplicate lamp %d: %q", id, name)
		}
		seen[name] = true
	}

	// 1. Dynamic 1..X byte logical unescaping: URL-encoded JSON {%22id%22:%221%22} must NOT light LampTemplateTag!
	litJSON1 := secvec.IgniteL1MicroDFA([]byte("{%22id%22:%2212345%22}"), morpheme.ModeQuery, nil)
	if litJSON1.Has(secvec.LampTemplateTag) || litJSON1.Has(secvec.LampTemplateExpr) {
		t.Fatalf("URL-encoded JSON false-lit template lamp: %v", litJSON1.Names())
	}
	litJSONQuote := secvec.IgniteL1MicroDFA([]byte("{%27key%27:%27val%27}"), morpheme.ModeQuery, nil)
	if litJSONQuote.Has(secvec.LampTemplateTag) {
		t.Fatalf("URL-encoded single-quoted brace false-lit LampTemplateTag: %v", litJSONQuote.Names())
	}

	// True SSTI tags ({%=, {% , %7B%25%3D, {{7*7}}, ${jndi:ldap://...}) MUST light template lamps!
	for _, tc := range []struct {
		in   string
		mode morpheme.InputMode
		want secvec.LampID
	}{
		{"{%= 7*7 %}", morpheme.ModeQuery, secvec.LampTemplateTag},
		{"%7B%25%3D7*7%25%7D", morpheme.ModeQuery, secvec.LampTemplateTag},
		{"{{7*7}}", morpheme.ModeQuery, secvec.LampTemplateExpr},
		{"%7B%7Bconfig.items()%7D%7D", morpheme.ModeQuery, secvec.LampTemplateExpr},
		{"${7*7}", morpheme.ModeJSON, secvec.LampTemplateExpr},
		{"#{7*7}", morpheme.ModePayload, secvec.LampTemplateExpr},
		{"%{7*7}", morpheme.ModePayload, secvec.LampTemplateExpr},
	} {
		got := secvec.IgniteL1MicroDFA([]byte(tc.in), tc.mode, nil)
		if !got.Has(tc.want) {
			t.Fatalf("input %q mode=%v missed %s (got %v)", tc.in, tc.mode, tc.want, got.Names())
		}
	}

	// 2. OptanonConsent timezone "(Pakistan Standard Time)" + "=0", User-Agent "Mozilla/5.0 (Macintosh...)",
	// log arrows "->", "=>", prose "Food Delivery or Pickup", and normal Chinese/CJK UTF-8 must NOT false-ignite!
	optanon := []byte("isGpcEnabled=0&datestamp=Wed+Dec+25+2026+10%3A20%3A30+GMT%2B0500+(Pakistan+Standard+Time)&version=202402.1.0&groups=C0001%3A1")
	litOpt := secvec.IgniteL1MicroDFA(optanon, morpheme.ModeQuery, nil)
	if litOpt.Has(secvec.LampSQLPredicate) || litOpt.Has(secvec.LampJSMemberCall) {
		t.Fatalf("OptanonConsent timezone false-lit: %v", litOpt.Names())
	}
	for _, benign := range []string{
		"step1 -> step2 => done",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
		"Food Delivery or Pickup from Store",
		"订单备注：请在下午送达，谢谢！（无需餐具，正常配送）",
		"rgb(255, 128, 0)",
	} {
		got := secvec.IgniteL1MicroDFA([]byte(benign), morpheme.ModePayload, nil)
		if got.HasAny(secvec.LampBit(secvec.LampSQLPredicate) | secvec.LampBit(secvec.LampJSMemberCall) | secvec.LampBit(secvec.LampTemplateExpr) | secvec.LampBit(secvec.LampHTMLMarkup) | secvec.LampBit(secvec.LampMemberWrite)) {
			t.Fatalf("benign input %q false-lit attack lamps: %v", benign, got.Names())
		}
	}

	// Fullwidth ASCII evasion (U+FF01..U+FF5E), C1 NEL (1%c2%85OR%c2%851=1), ZWSP (SEL\u200BECT),
	// JS member call (window.open(1)), and true SQL predicates MUST light their exact lamps!
	if got := secvec.IgniteL1MicroDFA([]byte("window.open(1)"), morpheme.ModePayload, nil); !got.Has(secvec.LampJSMemberCall) || got.Has(secvec.LampSQLPredicate) {
		t.Fatalf("window.open(1) should light LampJSMemberCall ONLY (unbound from SQL), got %v", got.Names())
	}
	if got := secvec.IgniteL1MicroDFA([]byte("１＇　ＯＲ　＇１＇＝＇１"), morpheme.ModePayload, nil); !got.Has(secvec.LampSQLPredicate) {
		t.Fatalf("fullwidth SQLi missed LampSQLPredicate: %v", got.Names())
	}
	if got := secvec.IgniteL1MicroDFA([]byte("1%c2%85OR%c2%851=1"), morpheme.ModeQuery, nil); !got.Has(secvec.LampSQLPredicate) {
		t.Fatalf("C1 NEL SQLi missed LampSQLPredicate: %v", got.Names())
	}
	if got := secvec.IgniteL1MicroDFA([]byte("SEL\u200BECT * FROM users"), morpheme.ModePayload, nil); !got.Has(secvec.LampSQLPredicate) {
		t.Fatalf("ZWSP-split SELECT missed LampSQLPredicate: %v", got.Names())
	}
	if got := secvec.IgniteL1MicroDFA([]byte("｛｛7*7｝｝"), morpheme.ModePayload, nil); !got.Has(secvec.LampTemplateExpr) {
		t.Fatalf("fullwidth SSTI missed LampTemplateExpr: %v", got.Names())
	}

	// 3. Verify fine-grained physical AST subtree pruning in LampsToActiveGrammars:
	// LampRelativePath must NOT enable GrammarASTSQL, GrammarASTMarkup, GrammarASTShell, or GrammarASTTemplate!
	gPath := secvec.LampsToActiveGrammars(secvec.LampBit(secvec.LampRelativePath), false)
	if gPath&morpheme.GrammarASTPath == 0 || gPath&(morpheme.GrammarASTSQL|morpheme.GrammarASTMarkup|morpheme.GrammarASTShell|morpheme.GrammarASTTemplate) != 0 {
		t.Fatalf("LampRelativePath failed physical AST subtree pruning: 0x%x", gPath)
	}

	// True SQL predicates MUST light LampSQLPredicate!
	for _, sqli := range []string{
		"1) OR (1=1",
		"' OR '1'='1",
		"1%27%20AND%20SLEEP(5)--",
		"(SELECT 1 FROM dual)",
		"1')||(a=1",
		"id > 10",
	} {
		got := secvec.IgniteL1MicroDFA([]byte(sqli), morpheme.ModeQuery, nil)
		if !got.Has(secvec.LampSQLPredicate) {
			t.Fatalf("SQLi %q missed LampSQLPredicate (got %v)", sqli, got.Names())
		}
	}
}

func TestIslandWhiteBoxDiagModesAndZeroAllocHotPath(t *testing.T) {
	// Mode 1: Single-sample Payload & HTTP FN/FP diagnosis
	repAtk, err := secvec.DiagnosePayloadIslands([]byte("1' OR 1=1--"), morpheme.ModeQuery, "sqli")
	if err != nil || !repAtk.ReactiveAlert || repAtk.FNBucket != secvec.FNTriageAligned || repAtk.DarkLampMask != 0 {
		t.Fatalf("unexpected attack payload diag: err=%v rep=%+v", err, repAtk)
	}

	rawBenignHTTP := []byte("GET /prints?page=2&meta=%7B%22view%22%3A%22grid%22%2C%22count%22%3A12%7D HTTP/1.1\r\nHost: shop.example\r\nCookie: OptanonConsent=isGpcEnabled=0&datestamp=Wed+Dec+25+2026+10:20:30+GMT+0500+(Pakistan+Standard+Time)\r\n\r\n")
	repBen, err := secvec.DiagnoseHTTPIslands(rawBenignHTTP, "benign")
	if err != nil || repBen.ReactiveAlert || repBen.FPBucket != secvec.FPTriageAligned || repBen.DarkLampMask != 0 {
		t.Fatalf("unexpected benign HTTP diag: err=%v rep=%+v", err, repBen)
	}

	rawAtkHTTP := []byte("POST /api/login HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nuser=admin%27+OR+%271%27%3D%271")
	repHTTPAtk, err := secvec.DiagnoseHTTPIslands(rawAtkHTTP, "sqli")
	if err != nil || !repHTTPAtk.ReactiveAlert || repHTTPAtk.FNBucket != secvec.FNTriageAligned {
		t.Fatalf("unexpected attack HTTP diag: err=%v rep=%+v", err, repHTTPAtk)
	}
	if md := repHTTPAtk.FormatMarkdown(); !strings.Contains(md, "LampSQLPredicate") {
		t.Fatalf("markdown missing LampSQLPredicate:\n%s", md)
	}

	// Mode 3: Batch framed corpus profiler + ForceAllLampsLit differential oracle
	var framedBuf bytes.Buffer
	writeFrame := func(id uint32, label byte, req []byte) {
		var h [9]byte
		binary.BigEndian.PutUint32(h[:4], id)
		h[4] = label
		binary.BigEndian.PutUint32(h[5:], uint32(len(req)))
		framedBuf.Write(h[:])
		framedBuf.Write(req)
	}
	writeFrame(1, 0, rawBenignHTTP)
	writeFrame(2, 1, rawAtkHTTP)
	prof, err := secvec.ProfileHTTPIslandCorpus(&framedBuf, "framed", true, true)
	if err != nil || prof.DarkLampBugs != 0 || prof.Funnel.TotalRequests != 2 {
		t.Fatalf("batch corpus profile failed: err=%v prof=%+v", err, prof)
	}

	// Production hot-path zero-overhead check (w.islandDiag == nil)
	det, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if _, err := det.DetectInto(rawBenignHTTP, cfg, nil, &w); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		_, _ = det.DetectInto(rawBenignHTTP, cfg, nil, &w)
	})
	if allocs > 0 {
		t.Fatalf("production hot path allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestIslandDiagKeepsCandidatesSeparate(t *testing.T) {
	for _, sample := range []string{"<strong>Annual report</strong>", "/assets/2026/annual/report.pdf"} {
		rep, err := secvec.DiagnosePayloadIslands([]byte(sample), morpheme.ModePayload, "benign")
		if err != nil {
			t.Fatal(err)
		}
		if rep.ReactiveAlert || rep.ForcedVerdictAvailable || rep.ForcedAlert || rep.ForcedFamily != "" || rep.ForcedRisk != 0 || rep.ForcedReview {
			t.Errorf("grammar candidates promoted to verdict for %q", sample)
		}
		if sample[0] == '<' && (rep.ForcedYieldMask == 0 || len(rep.Fields) != 1 || rep.Fields[0].ForcedYieldFamily == "" || rep.Fields[0].ForcedYieldSpan[1] <= rep.Fields[0].ForcedYieldSpan[0]) {
			t.Errorf("missing grammar candidate for %q: %+v", sample, rep.Fields)
		}
		if strings.Contains(rep.FormatMarkdown(), "Forced HTTP verdict") {
			t.Error("payload has no forced detector verdict")
		}
	}
}
