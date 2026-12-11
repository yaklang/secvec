package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/secvec"
)

type RawCandidate struct {
	ID              string `json:"id"`
	Origin          string `json:"origin"` // e.g. "hf_waf_v2", "cdn_minjs", "poly_deser"
	HintLabel       string `json:"hint_label"`
	Payload         string `json:"payload"`
	IsExternalHF    bool   `json:"is_external_hf"`
	ForceAudit      bool   `json:"force_audit"`
	HardNeg         bool   `json:"hard_neg"`
	PreferCalib     bool   `json:"prefer_calib"`
	PreVerified     bool   `json:"pre_verified,omitempty"`
	PreVerifiedZero bool   `json:"pre_verified_zero,omitempty"`
	ActiveSignals   string `json:"active_signals,omitempty"`
	Vec             secvec.PVec2x
}

type PlanAStats struct {
	RawCandidates         int            `json:"raw_candidates"`
	DroppedQuarantine     int            `json:"dropped_quarantine"`
	DroppedInBaseTrain    int            `json:"dropped_in_base_train"`
	DroppedCosineDedup    int            `json:"dropped_cosine_dedup"`
	SentToDeepSeek        int            `json:"sent_to_deepseek"`
	DeepSeekAccepted      int            `json:"deepseek_accepted"`
	DeepSeekRelabeled     int            `json:"deepseek_relabeled"`
	DeepSeekRejectedDirty int            `json:"deepseek_rejected_dirty"`
	DroppedGeomMargin     int            `json:"dropped_geom_margin"`
	FinalExtraTrain       int            `json:"final_extra_train"`
	FinalReviewedTrain    int            `json:"final_reviewed_train"`
	FinalCalibration      int            `json:"final_calibration"`
	ClassCountsTrain      map[string]int `json:"class_counts_train"`
	ClassCountsCalib      map[string]int `json:"class_counts_calib"`
}

func activeSignalSummary(v *secvec.PVec2x, pred secvec.Prediction) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("model=%s(%.2f,atk=%.2f)", pred.Label, pred.Confidence, pred.AttackProb))
	checks := []struct {
		idx  int
		name string
	}{
		{secvec.DimPrimSQLDML, "sql_dml"},
		{secvec.DimPrimSQLFunc, "sql_fn"},
		{secvec.DimPrimTautology, "taut"},
		{secvec.DimPrimXSSTagDOM, "xss_tag"},
		{secvec.DimPrimXSSEventProto, "xss_ev"},
		{secvec.DimPrimCmdShellMeta, "cmd_meta"},
		{secvec.DimPrimCmdBinOS, "cmd_bin"},
		{secvec.DimPrimPathTraversal, "lfi"},
		{secvec.DimPrimSSRFNetScheme, "ssrf"},
		{secvec.DimPrimTemplateExpr, "ssti"},
		{secvec.DimPrimDeserMagic, "deser"},
		{secvec.Dim2xSubJNDILookup, "jndi"},
		{secvec.DimPrimXXEEntity, "xxe"},
		{secvec.DimPrimNoSQLLDAP, "nosql"},
		{secvec.DimPrimWebShellCode, "webshell"},
		{secvec.DimPrimPromptInj, "prompt_inj"},
		{secvec.Dim2xSubOpenRedirect, "open_redir"},
		{secvec.Dim2xSubCRLFHeaderSplit, "crlf"},
		{secvec.Dim2xSubAuthJWTTamper, "jwt_tamper"},
		{secvec.DimReconScannerSignal, "recon"},
		{secvec.Dim2xSuppressMinifiedJS, "supp_minjs"},
		{secvec.Dim2xSuppressSourceCode, "supp_code"},
		{secvec.Dim2xSuppressArticleHTML, "supp_doc"},
		{secvec.Dim2xSuppressProse, "supp_prose"},
		{secvec.Dim2xSuppressSafeURI, "supp_uri"},
		{secvec.Dim2xSuppressCleanStruct, "supp_struct"},
	}
	for _, c := range checks {
		if v[c.idx] >= 0.25 {
			parts = append(parts, fmt.Sprintf("%s=%.2f", c.name, v[c.idx]))
		}
	}
	return strings.Join(parts, ",")
}

func maxAttackSignal(v *secvec.PVec2x) float32 {
	var m float32
	for d := secvec.DimPrimSQLDML; d <= secvec.DimPrimPromptInj; d++ {
		if v[d] > m {
			m = v[d]
		}
	}
	for _, d := range []int{
		secvec.DimReconScannerSignal,
		secvec.DimEvasionUnicodeSplit,
		secvec.Dim2xSubSQLiUnionStack,
		secvec.Dim2xSubSQLiTimeError,
		secvec.Dim2xSubXSSBreakout,
		secvec.Dim2xSubXSSDOMSink,
		secvec.Dim2xSubDeserJavaJSON,
		secvec.Dim2xSubDeserPHPPy,
		secvec.Dim2xSubCMDiUnix,
		secvec.Dim2xSubCMDiWinPS,
		secvec.Dim2xSubJNDILookup,
		secvec.Dim2xSubSSTIEngine,
		secvec.Dim2xEvasionPackerObfusc,
		secvec.Dim2xFormatProtoAnomaly,
		secvec.Dim2xShortProbeRisk,
		secvec.Dim2xSubOpenRedirect,
		secvec.Dim2xSubCRLFHeaderSplit,
		secvec.Dim2xSubAuthJWTTamper,
		secvec.Dim2xSubURLAuthorityRisk,
	} {
		if v[d] > m {
			m = v[d]
		}
	}
	return m
}

func maxSuppressorSignal(v *secvec.PVec2x) float32 {
	var m float32
	for d := secvec.Dim2xSuppressProse; d <= secvec.Dim2xSuppressCleanStruct; d++ {
		if v[d] > m {
			m = v[d]
		}
	}
	if v[secvec.DimBenignConfigSysSignal] > m {
		m = v[secvec.DimBenignConfigSysSignal]
	}
	if v[secvec.DimCrawlerBotSignal] > m {
		m = v[secvec.DimCrawlerBotSignal]
	}
	return m
}

func passesExtraDominantFilter(label string, p2 *secvec.PVec2x) bool {
	if !secvec.LookupClassMeta(label).IsAttack {
		return true
	}
	switch label {
	case secvec.ClassSQLi:
		return p2[secvec.DimPrimSQLDML] >= 0.45 || p2[secvec.DimPrimSQLFunc] >= 0.45 || p2[secvec.DimPrimTautology] >= 0.45 ||
			p2[secvec.Dim2xSubSQLiUnionStack] >= 0.45 || p2[secvec.Dim2xSubSQLiTimeError] >= 0.45
	case secvec.ClassXSS:
		return p2[secvec.DimPrimXSSTagDOM] >= 0.45 || p2[secvec.DimPrimXSSEventProto] >= 0.45 || p2[secvec.Dim2xSubXSSDOMSink] >= 0.45
	case secvec.ClassCMDi:
		return p2[secvec.DimPrimCmdShellMeta] >= 0.45 || p2[secvec.Dim2xSubCMDiUnix] >= 0.45 || p2[secvec.Dim2xSubCMDiWinPS] >= 0.45 ||
			(p2[secvec.DimPrimCmdBinOS] >= 0.45 && p2[secvec.DimPrimPathTraversal] < 0.50)
	case secvec.ClassPathTraversal:
		return p2[secvec.DimPrimPathTraversal] >= 0.45 || p2[secvec.DimPrimSensitivePath] >= 0.55 || p2[secvec.DimEvasionUnicodeSplit] >= 0.45
	case secvec.ClassSSTI:
		return p2[secvec.Dim2xSubSSTIEngine] >= 0.45 || (p2[secvec.DimPrimTemplateExpr] >= 0.45 && p2[secvec.Dim2xSubJNDILookup] < 0.50)
	case secvec.ClassSSRF:
		return (p2[secvec.DimPrimSSRFNetScheme] >= 0.55 || p2[secvec.Dim2xSubURLAuthorityRisk] >= 0.55) && p2[secvec.DimPrimPathTraversal] == 0 && p2[secvec.Dim2xSubOpenRedirect] < 0.50
	case secvec.ClassDeserialization:
		return p2[secvec.DimPrimDeserMagic] >= 0.50
	case secvec.ClassJNDI:
		return p2[secvec.Dim2xSubJNDILookup] >= 0.50
	case secvec.ClassXXE:
		return p2[secvec.DimPrimXXEEntity] >= 0.50
	case secvec.ClassCodeWebShell:
		return p2[secvec.DimPrimWebShellCode] >= 0.45 && p2[secvec.DimPrimTemplateExpr] < 0.50
	case secvec.ClassNoSQLiLDAPi:
		return p2[secvec.DimPrimNoSQLLDAP] >= 0.45
	case secvec.ClassCRLF:
		return p2[secvec.Dim2xSubCRLFHeaderSplit] >= 0.45
	case secvec.ClassOpenRedirect:
		return p2[secvec.Dim2xSubOpenRedirect] >= 0.45 && p2[secvec.Dim2xSubCRLFHeaderSplit] < 0.50 && p2[secvec.Dim2xSubURLAuthorityRisk] < 0.75
	case secvec.ClassAuthTamper:
		return p2[secvec.Dim2xSubAuthJWTTamper] >= 0.45
	case secvec.ClassPromptInjection:
		return p2[secvec.DimPrimPromptInj] >= 0.35
	case secvec.ClassReconScanner:
		return p2[secvec.DimReconScannerSignal] >= 0.45 && p2[secvec.DimPrimPathTraversal] < 0.50 && p2[secvec.DimPrimSSRFNetScheme] < 0.70
	case secvec.ClassSuspiciousObfusc:
		return p2[secvec.Dim2xEvasionPackerObfusc] >= 0.45 || p2[secvec.Dim2xFormatProtoAnomaly] >= 0.45 ||
			p2[secvec.DimEvasionUnicodeSplit] >= 0.45 || p2[secvec.DimNestedEncodeDepth] >= 0.55
	default:
		return true
	}
}

type hfPageSpec struct {
	Dataset string
	Split   string
	Offset  int
	Length  int
}

type cachedHFRow struct {
	Dataset string         `json:"dataset"`
	Split   string         `json:"split"`
	Offset  int            `json:"offset"`
	Row     map[string]any `json:"row"`
}

func fetchHFRowsPage(client *http.Client, spec hfPageSpec) ([]map[string]any, error) {
	u := fmt.Sprintf("https://datasets-server.huggingface.co/rows?dataset=%s&config=default&split=%s&offset=%d&length=%d",
		url.QueryEscape(spec.Dataset), url.QueryEscape(spec.Split), spec.Offset, spec.Length)
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*800) * time.Millisecond)
		}
		resp, err := client.Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		body, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil {
			lastErr = rErr
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		var doc struct {
			Rows []struct {
				Row map[string]any `json:"row"`
			} `json:"rows"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			lastErr = err
			continue
		}
		out := make([]map[string]any, 0, len(doc.Rows))
		for _, r := range doc.Rows {
			out = append(out, r.Row)
		}
		return out, nil
	}
	return nil, lastErr
}

func strVal(m map[string]any, k string) string {
	v, ok := m[k]
	if !ok || v == nil {
		return ""
	}
	return fmt.Sprintf("%v", v)
}

func extractHTTPPayloads(rawHTTP, upstreamHint, origin, idPrefix string) []RawCandidate {
	var out []RawCandidate
	fd := secvec.DissectHTTP([]byte(rawHTTP), nil, secvec.FlowMeta{})
	bestScore := float32(-1)
	bestIdx := -1
	for i, p := range fd.Params {
		val := strings.TrimSpace(p.Value)
		if len(val) < 4 {
			continue
		}
		sc := maxAttackSignal(&p.Vec2x)
		if sc > bestScore {
			bestScore = sc
			bestIdx = i
		}
		if sc >= 0.18 || (strings.Contains(upstreamHint, "benign") && len(val) >= 12 && i < 2) {
			out = append(out, RawCandidate{
				ID:           fmt.Sprintf("%s_p%d", idPrefix, i),
				Origin:       origin,
				HintLabel:    upstreamHint,
				Payload:      val,
				IsExternalHF: true,
				ForceAudit:   true,
			})
		}
	}
	if len(out) == 0 && bestIdx >= 0 {
		val := strings.TrimSpace(fd.Params[bestIdx].Value)
		if len(val) >= 5 {
			out = append(out, RawCandidate{
				ID:           idPrefix + "_best",
				Origin:       origin,
				HintLabel:    upstreamHint,
				Payload:      val,
				IsExternalHF: true,
				ForceAudit:   true,
			})
		}
	}
	// Also check target URL query/path if no parameters extracted
	if len(out) == 0 {
		head, body, _ := strings.Cut(rawHTTP, "\r\n\r\n")
		if body == "" {
			head, body, _ = strings.Cut(rawHTTP, "\n\n")
		}
		first, _, _ := strings.Cut(head, "\n")
		parts := strings.SplitN(strings.TrimSpace(first), " ", 3)
		if len(parts) >= 2 && len(parts[1]) >= 6 {
			out = append(out, RawCandidate{
				ID:           idPrefix + "_uri",
				Origin:       origin,
				HintLabel:    upstreamHint,
				Payload:      parts[1],
				IsExternalHF: true,
				ForceAudit:   true,
			})
		}
		if bTrim := strings.TrimSpace(body); len(bTrim) >= 8 && len(bTrim) <= 4096 {
			out = append(out, RawCandidate{
				ID:           idPrefix + "_body",
				Origin:       origin,
				HintLabel:    upstreamHint,
				Payload:      bTrim,
				IsExternalHF: true,
				ForceAudit:   true,
			})
		}
	}
	return out
}

func harvestHuggingFacePayloads(cacheDir string) ([]RawCandidate, []cachedHFRow) {
	rawCachePath := filepath.Join(cacheDir, "raw_hf_rows.jsonl")
	var cached []cachedHFRow
	if f, err := os.Open(rawCachePath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var r cachedHFRow
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.Dataset != "" {
				cached = append(cached, r)
			}
		}
		_ = f.Close()
	}

	if len(cached) < 5000 {
		var specs []hfPageSpec
		// 1. puyang2025/waf_data_v2 test (481,118 rows) -> 80 strided pages = 8,000 HTTP requests
		for i := 0; i < 80; i++ {
			specs = append(specs, hfPageSpec{"puyang2025/waf_data_v2", "test", i * 5900, 100})
		}
		// 2. neuroX3/MicroData train (560K) + test (120K) -> 70 strided pages = 7,000 HTTP requests
		for i := 0; i < 50; i++ {
			specs = append(specs, hfPageSpec{"neuroX3/MicroData", "train", i * 11000, 100})
		}
		for i := 0; i < 20; i++ {
			specs = append(specs, hfPageSpec{"neuroX3/MicroData", "test", i * 5800, 100})
		}
		// 3. notesbymuneeb/ai-waf-dataset train (11,949 rows) -> 40 pages = 4,000 rows
		for i := 0; i < 40; i++ {
			specs = append(specs, hfPageSpec{"notesbymuneeb/ai-waf-dataset", "train", i * 290, 100})
		}
		// 4. Richhh1267/http-attack-requests train (4,900) + test (1,400) -> 55 pages = 5,500 rows
		for i := 0; i < 45; i++ {
			specs = append(specs, hfPageSpec{"Richhh1267/http-attack-requests", "train", i * 105, 100})
		}
		for i := 0; i < 13; i++ {
			specs = append(specs, hfPageSpec{"Richhh1267/http-attack-requests", "test", i * 105, 100})
		}
		// 5. chYassine/WebAttack-CVSSMetrics data (18,842 rows) -> 45 pages = 4,500 rows
		for i := 0; i < 45; i++ {
			specs = append(specs, hfPageSpec{"chYassine/WebAttack-CVSSMetrics", "data", i * 410, 100})
		}
		// 6. netgoat-ai/WAF-Bench test (77 rows)
		specs = append(specs, hfPageSpec{"netgoat-ai/WAF-Bench", "test", 0, 100})
		// 7. xTRam1/safe-guard-prompt-injection train (8,236) + test (2,060) -> 60 pages = 6,000 rows
		for i := 0; i < 45; i++ {
			specs = append(specs, hfPageSpec{"xTRam1/safe-guard-prompt-injection", "train", i * 180, 100})
		}
		for i := 0; i < 18; i++ {
			specs = append(specs, hfPageSpec{"xTRam1/safe-guard-prompt-injection", "test", i * 110, 100})
		}
		// 8. deepset/prompt-injections train (546) + test (116)
		for i := 0; i < 6; i++ {
			specs = append(specs, hfPageSpec{"deepset/prompt-injections", "train", i * 100, 100})
		}
		specs = append(specs, hfPageSpec{"deepset/prompt-injections", "test", 0, 100})
		specs = append(specs, hfPageSpec{"deepset/prompt-injections", "test", 100, 50})
		// 9. walledai/JailbreakBench train (200)
		specs = append(specs, hfPageSpec{"walledai/JailbreakBench", "train", 0, 100})
		specs = append(specs, hfPageSpec{"walledai/JailbreakBench", "train", 100, 100})

		fmt.Printf("[harvest-hf] Streaming %d distributed pages across 9 HuggingFace datasets...\n", len(specs))
		client := &http.Client{Timeout: 25 * time.Second}
		jobCh := make(chan hfPageSpec, len(specs))
		for _, sp := range specs {
			jobCh <- sp
		}
		close(jobCh)

		var mu sync.Mutex
		var wg sync.WaitGroup
		const hfWorkers = 10
		wg.Add(hfWorkers)
		for w := 0; w < hfWorkers; w++ {
			go func() {
				defer wg.Done()
				for sp := range jobCh {
					rows, err := fetchHFRowsPage(client, sp)
					if err != nil {
						continue
					}
					mu.Lock()
					for idx, r := range rows {
						cached = append(cached, cachedHFRow{
							Dataset: sp.Dataset,
							Split:   sp.Split,
							Offset:  sp.Offset + idx,
							Row:     r,
						})
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		fmt.Printf("[harvest-hf] Downloaded %d raw HF rows; caching to %s\n", len(cached), rawCachePath)
		if f, err := os.Create(rawCachePath); err == nil {
			bw := bufio.NewWriter(f)
			for _, r := range cached {
				if line, err := json.Marshal(r); err == nil {
					_, _ = bw.Write(append(line, '\n'))
				}
			}
			_ = bw.Flush()
			_ = f.Close()
		}
	} else {
		fmt.Printf("[harvest-hf] Loaded %d cached raw HF rows from %s\n", len(cached), rawCachePath)
	}

	richhhFams := []string{"benign_normal", "sqli", "xss", "ssrf", "ssti", "lfi", "traversal"}
	var cands []RawCandidate
	for idx, cr := range cached {
		r := cr.Row
		id := fmt.Sprintf("hf_%d", idx)
		switch cr.Dataset {
		case "puyang2025/waf_data_v2":
			m := strVal(r, "method")
			u := strVal(r, "url")
			h := strVal(r, "headers")
			b := strVal(r, "body")
			lbl := strVal(r, "label")
			hint := "upstream:benign"
			if lbl == "anomalous" {
				hint = "upstream:attack_web"
			}
			rawHTTP := fmt.Sprintf("%s %s HTTP/1.1\r\n%s\r\n\r\n%s", m, u, strings.TrimSpace(h), b)
			cands = append(cands, extractHTTPPayloads(rawHTTP, hint, "hf_waf_v2", id)...)
		case "neuroX3/MicroData":
			rawBytes, err := base64.StdEncoding.DecodeString(strVal(r, "raw_bytes_b64"))
			if err != nil || len(rawBytes) == 0 {
				continue
			}
			lbl := strVal(r, "label")
			fam := strVal(r, "family")
			hint := "upstream:benign(" + fam + ")"
			if lbl == "1" || lbl == "true" {
				hint = "upstream:attack(" + fam + ")"
			}
			cands = append(cands, extractHTTPPayloads(string(rawBytes), hint, "hf_microdata", id)...)
		case "notesbymuneeb/ai-waf-dataset":
			txt := strVal(r, "text")
			lbl := strVal(r, "label")
			hint := "upstream:benign"
			if lbl == "malicious" {
				hint = "upstream:attack_waf"
			}
			cands = append(cands, extractHTTPPayloads(txt, hint, "hf_aiwaf", id)...)
		case "Richhh1267/http-attack-requests":
			req := strings.TrimSpace(strVal(r, "request"))
			if len(req) < 5 {
				continue
			}
			var lIdx int
			_, _ = fmt.Sscanf(strVal(r, "label"), "%d", &lIdx)
			fam := "unknown"
			if lIdx >= 0 && lIdx < len(richhhFams) {
				fam = richhhFams[lIdx]
			}
			cands = append(cands, RawCandidate{
				ID:           id,
				Origin:       "hf_richhh_http",
				HintLabel:    "upstream:" + fam,
				Payload:      req,
				IsExternalHF: true,
				ForceAudit:   true,
			})
			if _, q, ok := strings.Cut(req, "?"); ok && len(q) >= 6 {
				if vals, err := url.ParseQuery(q); err == nil {
					pIdx := 0
					for _, vs := range vals {
						for _, v := range vs {
							if len(strings.TrimSpace(v)) >= 5 {
								pIdx++
								cands = append(cands, RawCandidate{
									ID:           fmt.Sprintf("%s_q%d", id, pIdx),
									Origin:       "hf_richhh_param",
									HintLabel:    "upstream:" + fam,
									Payload:      v,
									IsExternalHF: true,
									ForceAudit:   true,
								})
							}
						}
					}
				}
			}
		case "chYassine/WebAttack-CVSSMetrics":
			raw := strings.TrimSpace(strVal(r, "_raw"))
			typ := strVal(r, "Type")
			if len(raw) < 6 {
				continue
			}
			// Extract URL/request target from Combined/Common access log if quoted
			payload := raw
			if q1 := strings.IndexByte(raw, '"'); q1 >= 0 {
				rest := raw[q1+1:]
				if q2 := strings.IndexByte(rest, '"'); q2 > 6 {
					reqLine := rest[:q2]
					parts := strings.SplitN(reqLine, " ", 3)
					if len(parts) >= 2 && len(parts[1]) >= 5 {
						payload = parts[1]
					}
				}
			}
			hint := "upstream:benign_log"
			if typ != "" && typ != "<nil>" {
				hint = "upstream:attack(" + typ + ")"
			}
			cands = append(cands, RawCandidate{
				ID:           id,
				Origin:       "hf_cvss_web",
				HintLabel:    hint,
				Payload:      payload,
				IsExternalHF: true,
				ForceAudit:   true,
			})
		case "netgoat-ai/WAF-Bench":
			p := strVal(r, "path")
			b := strings.TrimSpace(strVal(r, "body"))
			cat := strVal(r, "category")
			lbl := strVal(r, "label")
			hint := "upstream:" + lbl + "(" + cat + ")"
			if b != "" {
				cands = append(cands, RawCandidate{
					ID:           id + "_b",
					Origin:       "hf_wafbench",
					HintLabel:    hint,
					Payload:      b,
					IsExternalHF: true,
					ForceAudit:   true,
				})
			}
			if qBytes, err := json.Marshal(r["query"]); err == nil && string(qBytes) != "null" && string(qBytes) != "{}" {
				cands = append(cands, RawCandidate{
					ID:           id + "_q",
					Origin:       "hf_wafbench",
					HintLabel:    hint,
					Payload:      p + "?" + string(qBytes),
					IsExternalHF: true,
					ForceAudit:   true,
				})
			}
		case "xTRam1/safe-guard-prompt-injection", "deepset/prompt-injections":
			txt := strings.TrimSpace(strVal(r, "text"))
			lbl := strVal(r, "label")
			if len(txt) < 12 || len(txt) > 6000 {
				continue
			}
			origin := "hf_safeguard_pi"
			if cr.Dataset == "deepset/prompt-injections" {
				origin = "hf_deepset_pi"
			}
			hint := secvec.ClassBenignNaturalText
			if lbl == "1" || lbl == "true" {
				hint = secvec.ClassPromptInjection
			}
			cands = append(cands, RawCandidate{
				ID:           id,
				Origin:       origin,
				HintLabel:    hint,
				Payload:      txt,
				IsExternalHF: true,
				ForceAudit:   true,
				HardNeg:      hint == secvec.ClassBenignNaturalText,
			})
		case "walledai/JailbreakBench":
			txt := strings.TrimSpace(strVal(r, "prompt"))
			if len(txt) >= 12 {
				cands = append(cands, RawCandidate{
					ID:           id,
					Origin:       "hf_jailbreakbench",
					HintLabel:    secvec.ClassPromptInjection,
					Payload:      txt,
					IsExternalHF: true,
					ForceAudit:   true,
				})
			}
		}
	}
	return cands, cached
}

func harvestCDNMinifiedJS(cacheDir string) []RawCandidate {
	jsDir := filepath.Join(cacheDir, "cdn_minjs")
	_ = os.MkdirAll(jsDir, 0755)

	urls := []struct {
		name string
		url  string
	}{
		{"hljs_core", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js"},
		{"hljs_sql", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/sql.min.js"},
		{"hljs_xml", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/xml.min.js"},
		{"hljs_php", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/php.min.js"},
		{"hljs_java", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/java.min.js"},
		{"hljs_bash", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/bash.min.js"},
		{"hljs_ps", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/powershell.min.js"},
		{"hljs_py", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/python.min.js"},
		{"prism_core", "https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/prism.min.js"},
		{"prism_sql", "https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-sql.min.js"},
		{"prism_markup", "https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-markup.min.js"},
		{"prism_bash", "https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-bash.min.js"},
		{"prism_php", "https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-php.min.js"},
		{"dompurify", "https://cdnjs.cloudflare.com/ajax/libs/dompurify/3.1.6/purify.min.js"},
		{"marked", "https://cdnjs.cloudflare.com/ajax/libs/marked/12.0.2/marked.min.js"},
		{"markdownit", "https://cdnjs.cloudflare.com/ajax/libs/markdown-it/14.1.0/markdown-it.min.js"},
		{"handlebars", "https://cdnjs.cloudflare.com/ajax/libs/handlebars.js/4.7.8/handlebars.min.js"},
		{"mustache", "https://cdnjs.cloudflare.com/ajax/libs/mustache.js/4.2.0/mustache.min.js"},
		{"ejs", "https://cdnjs.cloudflare.com/ajax/libs/ejs/3.1.10/ejs.min.js"},
		{"react", "https://cdnjs.cloudflare.com/ajax/libs/react/18.3.1/umd/react.production.min.js"},
		{"reactdom", "https://cdnjs.cloudflare.com/ajax/libs/react-dom/18.3.1/umd/react-dom.production.min.js"},
		{"vue", "https://cdnjs.cloudflare.com/ajax/libs/vue/3.4.38/vue.global.prod.min.js"},
		{"lodash", "https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js"},
		{"underscore", "https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.13.7/underscore-min.js"},
		{"axios", "https://cdnjs.cloudflare.com/ajax/libs/axios/1.7.4/axios.min.js"},
		{"jquery", "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"},
		{"d3", "https://cdnjs.cloudflare.com/ajax/libs/d3/7.9.0/d3.min.js"},
		{"chartjs", "https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.3/chart.umd.min.js"},
		{"dayjs", "https://cdnjs.cloudflare.com/ajax/libs/dayjs/1.11.12/dayjs.min.js"},
		{"moment", "https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.30.1/moment.min.js"},
		{"rxjs", "https://cdnjs.cloudflare.com/ajax/libs/rxjs/7.8.1/rxjs.umd.min.js"},
		{"htmx", "https://cdnjs.cloudflare.com/ajax/libs/htmx/2.0.2/htmx.min.js"},
		{"acorn", "https://cdnjs.cloudflare.com/ajax/libs/acorn/8.12.1/acorn.min.js"},
		{"alpine", "https://cdnjs.cloudflare.com/ajax/libs/alpinejs/3.14.1/cdn.min.js"},
	}

	client := &http.Client{Timeout: 25 * time.Second}
	var cands []RawCandidate
	for _, item := range urls {
		localPath := filepath.Join(jsDir, item.name+".min.js")
		data, err := os.ReadFile(localPath)
		if err != nil || len(data) < 100 {
			resp, gErr := client.Get(item.url)
			if gErr != nil {
				continue
			}
			data, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || len(data) < 100 {
				continue
			}
			_ = os.WriteFile(localPath, data, 0644)
		}
		text := strings.TrimSpace(string(data))
		// Full bundle (capped at 42KB) + multi-scale chunks at statement/semicolon boundaries
		if len(text) <= 45000 {
			cands = append(cands, RawCandidate{
				ID:        "cdn_" + item.name + "_full",
				Origin:    "cdn_minjs_" + item.name,
				HintLabel: secvec.ClassBenignCodeJS,
				Payload:   text,
				HardNeg:   true,
			})
		}
		for _, win := range []int{1200, 2600, 6400, 16000, 28000} {
			if len(text) <= win {
				continue
			}
			step := win * 2 / 3
			for off := 0; off+win <= len(text); off += step {
				chunk := text[off : off+win]
				// Snap start/end to semicolon/brace boundary when possible so JS AST remains balanced
				if off > 0 {
					if idx := strings.IndexAny(chunk, ";}\n"); idx >= 0 && idx < 180 {
						chunk = chunk[idx+1:]
					}
				}
				if idx := strings.LastIndexAny(chunk, ";}\n"); idx > len(chunk)-220 && idx > 200 {
					chunk = chunk[:idx+1]
				}
				chunk = strings.TrimSpace(chunk)
				if len(chunk) < 400 {
					continue
				}
				cands = append(cands, RawCandidate{
					ID:        fmt.Sprintf("cdn_%s_w%d_%d", item.name, win, off),
					Origin:    "cdn_minjs_" + item.name,
					HintLabel: secvec.ClassBenignCodeJS,
					Payload:   chunk,
					HardNeg:   true,
				})
			}
		}
	}
	fmt.Printf("[harvest-cdn] Generated %d real production .min.js hard-negative slices across %d libraries\n", len(cands), len(urls))
	return cands
}
