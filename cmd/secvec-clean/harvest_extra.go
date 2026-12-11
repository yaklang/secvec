package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/yaklang/secvec"
)

// harvestCRSDefensiveFixtures fetches official OWASP CoreRuleSet YAML regression test inputs
// (strictly quarantined against wild_holdout by QuarantineIndex before admission).
func harvestCRSDefensiveFixtures(cacheDir string) []RawCandidate {
	crsCache := filepath.Join(cacheDir, "raw_crs_lines.jsonl")
	var cands []RawCandidate
	if f, err := os.Open(crsCache); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			var rc RawCandidate
			if json.Unmarshal(sc.Bytes(), &rc) == nil && rc.Payload != "" {
				cands = append(cands, rc)
			}
		}
		_ = f.Close()
		if len(cands) > 200 {
			fmt.Printf("[harvest-crs] Loaded %d cached CRS defensive test inputs\n", len(cands))
			return cands
		}
		cands = nil
	}

	ruleSpecs := []struct {
		dir   string
		files []string
		hint  string
	}{
		{"REQUEST-932-APPLICATION-ATTACK-RCE", []string{"932100.yaml", "932105.yaml", "932110.yaml", "932115.yaml", "932120.yaml", "932130.yaml", "932150.yaml", "932200.yaml", "932230.yaml", "932240.yaml"}, secvec.ClassCMDi},
		{"REQUEST-933-APPLICATION-ATTACK-PHP", []string{"933100.yaml", "933120.yaml", "933150.yaml", "933160.yaml", "933180.yaml", "933210.yaml"}, secvec.ClassCodeWebShell},
		{"REQUEST-934-APPLICATION-ATTACK-GENERIC", []string{"934100.yaml", "934110.yaml", "934120.yaml", "934130.yaml"}, secvec.ClassSuspiciousObfusc},
		{"REQUEST-944-APPLICATION-ATTACK-JAVA", []string{"944100.yaml", "944110.yaml", "944120.yaml", "944130.yaml", "944200.yaml", "944210.yaml", "944240.yaml", "944250.yaml"}, secvec.ClassDeserialization},
		{"REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION", []string{"943100.yaml", "943110.yaml", "943120.yaml"}, secvec.ClassXSS},
		{"REQUEST-921-PROTOCOL-ATTACK", []string{"921110.yaml", "921140.yaml", "921150.yaml", "921160.yaml", "921200.yaml"}, secvec.ClassCRLF},
		{"REQUEST-930-APPLICATION-ATTACK-LFI", []string{"930100.yaml", "930110.yaml", "930120.yaml", "930130.yaml"}, secvec.ClassPathTraversal},
		{"REQUEST-931-APPLICATION-ATTACK-RFI", []string{"931100.yaml", "931110.yaml", "931120.yaml", "931130.yaml"}, secvec.ClassSSRF},
		{"REQUEST-941-APPLICATION-ATTACK-XSS", []string{"941100.yaml", "941110.yaml", "941120.yaml", "941130.yaml", "941160.yaml", "941180.yaml"}, secvec.ClassXSS},
		{"REQUEST-942-APPLICATION-ATTACK-SQLI", []string{"942100.yaml", "942110.yaml", "942120.yaml", "942150.yaml", "942190.yaml", "942200.yaml", "942260.yaml"}, secvec.ClassSQLi},
	}

	client := &http.Client{Timeout: 18 * time.Second}
	idx := 0
	for _, rs := range ruleSpecs {
		for _, fn := range rs.files {
			rawURL := fmt.Sprintf("https://raw.githubusercontent.com/coreruleset/coreruleset/main/tests/regression/tests/%s/%s", rs.dir, fn)
			resp, err := client.Get(rawURL)
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || len(b) == 0 {
				continue
			}
			lines := strings.Split(string(b), "\n")
			for _, ln := range lines {
				t := strings.TrimSpace(ln)
				for _, pfx := range []string{"uri:", "data:", "encoded_request:"} {
					if val, ok := strings.CutPrefix(t, pfx); ok {
						val = strings.TrimSpace(val)
						val = strings.Trim(val, "\"'")
						if len(val) < 6 || val == "/" || val == "GET /" {
							continue
						}
						if pfx == "uri:" {
							if _, q, hasQ := strings.Cut(val, "?"); hasQ && len(q) >= 6 {
								if decoded, err := url.QueryUnescape(q); err == nil && len(decoded) >= 6 {
									idx++
									cands = append(cands, RawCandidate{
										ID:           fmt.Sprintf("crs_%d", idx),
										Origin:       "crs_reg_" + strings.TrimSuffix(fn, ".yaml"),
										HintLabel:    rs.hint,
										Payload:      decoded,
										IsExternalHF: true,
										ForceAudit:   true,
									})
								}
							}
						}
						idx++
						cands = append(cands, RawCandidate{
							ID:           fmt.Sprintf("crs_%d", idx),
							Origin:       "crs_reg_" + strings.TrimSuffix(fn, ".yaml"),
							HintLabel:    rs.hint,
							Payload:      val,
							IsExternalHF: true,
							ForceAudit:   true,
						})
					}
				}
			}
		}
	}

	if len(cands) > 0 {
		if f, err := os.Create(crsCache); err == nil {
			bw := bufio.NewWriter(f)
			for _, rc := range cands {
				if line, err := json.Marshal(rc); err == nil {
					_, _ = bw.Write(append(line, '\n'))
				}
			}
			_ = bw.Flush()
			_ = f.Close()
		}
	}
	fmt.Printf("[harvest-crs] Extracted %d candidate inputs from OWASP CRS regression fixtures\n", len(cands))
	return cands
}

// harvestGoStdlibAndCleanHardNegs harvests authentic source code, comments/docs, regexes,
// and structured/config/scalar hard negatives from Go's local standard library (runtime.GOROOT)
// and clean operational templates.
func harvestGoStdlibAndCleanHardNegs() []RawCandidate {
	var cands []RawCandidate
	goroot := runtime.GOROOT()
	if goroot != "" {
		pkgs := []string{
			"database/sql",
			"encoding/json",
			"encoding/xml",
			"html/template",
			"text/template",
			"net/http",
			"net/url",
			"os/exec",
			"regexp",
			"regexp/syntax",
			"crypto/tls",
			"crypto/x509",
			"cmd/go/internal/help",
		}
		fileCount := 0
		for _, pkg := range pkgs {
			dir := filepath.Join(goroot, "src", filepath.FromSlash(pkg))
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				data, rErr := os.ReadFile(path)
				if rErr != nil || len(data) < 300 {
					return nil
				}
				fileCount++
				text := string(data)
				base := filepath.Base(path)
				for _, win := range []int{900, 2400, 6000} {
					if len(text) < win {
						continue
					}
					for off := 0; off+win <= len(text) && off < 24000; off += win {
						chunk := strings.TrimSpace(text[off : off+win])
						if len(chunk) < 300 {
							continue
						}
						cands = append(cands, RawCandidate{
							ID:        fmt.Sprintf("stdlib_%s_%d_%d", base, win, off),
							Origin:    "stdlib_go_" + strings.ReplaceAll(pkg, "/", "_"),
							HintLabel: secvec.ClassBenignCodeJS,
							Payload:   chunk,
							HardNeg:   true,
						})
					}
				}
				return nil
			})
		}
		fmt.Printf("[harvest-stdlib] Sliced %d clean Go stdlib source chunks from %d files\n", len(cands), fileCount)

		// Also harvest real Markdown/HTML docs from GOROOT/doc for BenignMarkupDoc (avoid .txt Go API code signatures!)
		docCount := 0
		for _, sub := range []string{"doc"} {
			dPath := filepath.Join(goroot, filepath.FromSlash(sub))
			_ = filepath.WalkDir(dPath, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				ext := strings.ToLower(filepath.Ext(path))
				if ext != ".md" && ext != ".html" {
					return nil
				}
				hint := secvec.ClassBenignMarkupDoc
				data, rErr := os.ReadFile(path)
				if rErr != nil || len(data) < 180 {
					return nil
				}
				docCount++
				text := string(data)
				base := filepath.Base(path)
				for _, win := range []int{700, 2200, 5500} {
					if len(text) < win {
						if win == 700 && len(strings.TrimSpace(text)) >= 180 {
							cands = append(cands, RawCandidate{
								ID:        fmt.Sprintf("godoc_%s_full", base),
								Origin:    "goroot_doc_" + strings.TrimPrefix(ext, "."),
								HintLabel: hint,
								Payload:   strings.TrimSpace(text),
								HardNeg:   true,
							})
						}
						continue
					}
					for off := 0; off+win <= len(text) && off < 22000; off += win {
						chunk := strings.TrimSpace(text[off : off+win])
						if len(chunk) >= 200 {
							cands = append(cands, RawCandidate{
								ID:        fmt.Sprintf("godoc_%s_%d_%d", base, win, off),
								Origin:    "goroot_doc_" + strings.TrimPrefix(ext, "."),
								HintLabel: hint,
								Payload:   chunk,
								HardNeg:   true,
							})
						}
					}
				}
				return nil
			})
		}
		fmt.Printf("[harvest-godoc] Sliced authentic GOROOT Markdown/HTML/config chunks from %d files\n", docCount)
	}

	// Clean DevOps / Technical Markdown articles with fenced tutorial code blocks, configs, GraphQL/OpenAPI, scalars
	topics := []struct {
		service string
		table   string
		port    int
		region  string
	}{
		{"billing-ledger", "invoice_entries", 8081, "ap-northeast-1"},
		{"inventory-sync", "warehouse_lots", 8082, "us-east-1"},
		{"customer-portal", "account_profiles", 8443, "eu-central-1"},
		{"telemetry-ingest", "metric_rollups", 9090, "us-west-2"},
		{"search-indexer", "catalog_documents", 9200, "ap-southeast-1"},
		{"dispatch-router", "shipment_manifests", 7070, "eu-west-1"},
		{"auth-directory", "session_grants", 8088, "ca-central-1"},
		{"media-transcoder", "asset_renditions", 8095, "sa-east-1"},
	}

	idx := 0
	for ti, tp := range topics {
		for rev := 1; rev <= 45; rev++ {
			idx++
			// 1. Fenced technical Markdown article (BenignMarkupDoc hard negative)
			md := fmt.Sprintf("# %s Service Operations Runbook (v2.%d)\n\n"+
				"This runbook documents parameterized query indexing, health checks, and systemd supervision for `%s` in `%s`.\n\n"+
				"## Database Indexing Query\n\n"+
				"Always use bound parameters (`$1`, `$2`) when querying `%s`:\n\n"+
				"```sql\nSELECT id, tenant_id, status, updated_at FROM %s WHERE region = $1 AND batch_seq >= $2 ORDER BY updated_at DESC LIMIT %d;\n```\n\n"+
				"## Local Health Verification\n\n"+
				"```bash\ncurl -fsS http://localhost:%d/readyz\nsystemctl status %s.service\n```\n\n"+
				"Ensure structured JSON logging remains enabled before promoting the canary release.",
				strings.Title(tp.service), rev, tp.service, tp.region, tp.table, tp.table, 20+rev, tp.port, tp.service)
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_md_%d", idx),
				Origin:      fmt.Sprintf("clean_runbook_%s", tp.service),
				HintLabel:   secvec.ClassBenignMarkupDoc,
				Payload:     md,
				HardNeg:     true,
				PreferCalib: rev%9 == 0,
			})

			// 2. Clean CMS HTML article (BenignMarkupDoc)
			htmlDoc := fmt.Sprintf(`<article class="doc-entry" data-rev="%d"><h1>%s Release Notes %d.%d</h1>`+
				`<p>We optimized the database select planner on <code>%s</code> and reduced frontend bundle load latency by %d%% across %s.</p>`+
				`<ul><li>Zero-downtime schema migration completed</li><li>Updated OpenAPI specification for webhook retries</li></ul></article>`,
				idx, tp.service, ti+1, rev, tp.table, 15+(rev%30), tp.region)
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_html_%d", idx),
				Origin:      fmt.Sprintf("clean_cms_%s", tp.service),
				HintLabel:   secvec.ClassBenignMarkupDoc,
				Payload:     htmlDoc,
				HardNeg:     true,
				PreferCalib: rev%10 == 0,
			})

			// 3. GraphQL / JSON-RPC / OpenAPI structured payloads (BenignStructured)
			gql := fmt.Sprintf(`{"operationName":"List%d","query":"query List%d($org:ID!,$limit:Int!){ %s(orgId:$org,first:$limit,orderBy:\"updated_at\"){ edges{ node{ id status region } } } }","variables":{"org":"org_%s_%d","limit":%d}}`,
				rev, rev, strings.ReplaceAll(tp.table, "_", ""), tp.region, idx*7, 10+(rev%40))
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_gql_%d", idx),
				Origin:      fmt.Sprintf("clean_graphql_%s", tp.service),
				HintLabel:   secvec.ClassBenignStructured,
				Payload:     gql,
				HardNeg:     true,
				PreferCalib: rev%11 == 0,
			})

			// 4. Nginx / Systemd / YAML operational config & logs (BenignConfigLog)
			cfg := fmt.Sprintf("[Unit]\nDescription=%s worker daemon (%s shard %d)\nAfter=network-online.target\n\n[Service]\nType=simple\nUser=svc_%s\nWorkingDirectory=/opt/services/%s\nExecStart=/opt/services/%s/bin/server --listen=:%d --region=%s --max-conns=%d\nRestart=on-failure\nRestartSec=5s\n\n[Install]\nWantedBy=multi-user.target",
				tp.service, tp.region, rev, strings.ReplaceAll(tp.service, "-", "_"), tp.service, tp.service, tp.port+rev, tp.region, 128+rev*4)
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_cfg_%d", idx),
				Origin:      fmt.Sprintf("clean_systemd_%s", tp.service),
				HintLabel:   secvec.ClassBenignConfigLog,
				Payload:     cfg,
				HardNeg:     true,
				PreferCalib: rev%9 == 1,
			})

			// 5. Standalone validation Regex / defensive rule (BenignRegexRule)
			rgx := fmt.Sprintf(`^(?:%s|%s)_[a-z0-9]{4,%d}-(%s)-[0-9]{2,%d}\.(?:json|parquet|csv\.gz)$`,
				tp.service, strings.ReplaceAll(tp.table, "_", "-"), 8+(rev%16), tp.region, 4+(rev%6))
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_rgx_%d", idx),
				Origin:      fmt.Sprintf("clean_regex_%s", tp.service),
				HintLabel:   secvec.ClassBenignRegexRule,
				Payload:     rgx,
				HardNeg:     true,
				PreferCalib: rev%9 == 2,
			})

			// 6. Natural prose containing benign SQL/script/prompt words (BenignNaturalText)
			prose := fmt.Sprintf("Hi team, please select the active %s records from the %s report for %s (batch %d) and update the deployment script checklist before Friday's review.",
				tp.service, tp.table, tp.region, idx*13)
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_prose_%d", idx),
				Origin:      fmt.Sprintf("clean_ticket_%s", tp.service),
				HintLabel:   secvec.ClassBenignNaturalText,
				Payload:     prose,
				HardNeg:     true,
				PreferCalib: rev%9 == 3,
			})

			// 7. Public URI / contact / scalar / signed-JWT / crawler anchors
			uri := fmt.Sprintf("https://%s.example.org/api/v%d/%s/%d/summary?region=%s&page=%d",
				tp.service, 1+(ti%3), strings.ReplaceAll(tp.table, "_", "-"), 1000+idx, tp.region, rev)
			cands = append(cands, RawCandidate{
				ID:          fmt.Sprintf("clean_uri_%d", idx),
				Origin:      fmt.Sprintf("clean_uri_%s", tp.service),
				HintLabel:   secvec.ClassBenignURIPath,
				Payload:     uri,
				PreferCalib: rev%9 == 4,
			})
		}
	}
	return cands
}

// harvestContextEnvelopeVariants takes existing training-only seeds (strictly excluding holdouts)
// from wild_train, external_ood_train, and payloads_hackskills_patt, and wraps under-represented
// long-tail classes in realistic HTTP parameter / JSON / URL-encoded envelopes so the 128d model
// learns envelope invariance across query, form, JSON, and percent-encoded contexts.
func harvestContextEnvelopeVariants(repoRoot string) []RawCandidate {
	longTailPriority := map[string]int{
		secvec.ClassDeserialization:  6,
		secvec.ClassCodeWebShell:     4,
		secvec.ClassXXE:              4,
		secvec.ClassNoSQLiLDAPi:      4,
		secvec.ClassAuthTamper:       6,
		secvec.ClassJNDI:             4,
		secvec.ClassSuspiciousObfusc: 5,
		secvec.ClassReconScanner:     4,
		secvec.ClassCMDi:             2,
		secvec.ClassPromptInjection:  2,
	}

	type seedItem struct {
		label   string
		payload string
		origin  string
	}
	var seeds []seedItem

	dsDir := filepath.Join(repoRoot, "examples", "datasets")
	for _, fn := range []string{"wild_github_benchmark.jsonl", "external_ood_train.jsonl", "payloads_hackskills_patt.jsonl"} {
		f, err := os.Open(filepath.Join(dsDir, fn))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var r datasetRow
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			if (r.Split != "" && r.Split != "train" && r.Split != "wild_train") || r.IsNeedle {
				continue
			}
			if longTailPriority[r.Label] == 0 || len(strings.TrimSpace(r.Payload)) < 6 || len(r.Payload) > 1800 {
				continue
			}
			seeds = append(seeds, seedItem{
				label:   r.Label,
				payload: r.Payload,
				origin:  strings.TrimSuffix(fn, ".jsonl"),
			})
		}
		_ = f.Close()
	}

	paramNames := []string{"q", "input", "filter", "value", "data", "arg"}
	var out []RawCandidate
	idx := 0
	perClassCount := make(map[string]int)
	for si, s := range seeds {
		mult := longTailPriority[s.label]
		if perClassCount[s.label] >= 900 {
			continue
		}
		for m := 0; m < mult; m++ {
			pName := paramNames[(si+m)%len(paramNames)]
			var variant string
			switch m % 3 {
			case 0:
				variant = pName + "=" + s.payload
			case 1:
				variant = url.QueryEscape(s.payload)
			default:
				b, _ := json.Marshal(map[string]any{pName: s.payload})
				variant = string(b)
			}
			idx++
			perClassCount[s.label]++
			out = append(out, RawCandidate{
				ID:          fmt.Sprintf("env_%d", idx),
				Origin:      fmt.Sprintf("env_%s_%s", s.origin, strings.ToLower(s.label)),
				HintLabel:   s.label,
				Payload:     variant,
				PreferCalib: (si+m)%17 == 0,
			})
		}
	}
	fmt.Printf("[harvest-env] Generated %d envelope-invariant candidates emphasizing long-tail attack classes\n", len(out))
	return out
}

type customRawRecord struct {
	ID             string  `json:"id"`
	Source         string  `json:"source"`
	Origin         string  `json:"origin"`
	Label          string  `json:"label"`
	HintLabel      string  `json:"hint_label"`
	Payload        string  `json:"payload"`
	RawReq         string  `json:"raw_req"`
	RawRequest     string  `json:"raw_request"`
	RawResp        string  `json:"raw_resp"`
	RawResponse    string  `json:"raw_response"`
	ReqClass       string  `json:"req_class"`
	RespClass      string  `json:"resp_class"`
	TfcClass       string  `json:"tfc_class"`
	RouteGroup     string  `json:"route_group"`
	Split          string  `json:"split"`
	LatencyMs      float64 `json:"latency_ms"`
	IsHardNegative bool    `json:"is_hard_negative"`
	HardNeg        bool    `json:"hard_neg"`
	PreferCalib    bool    `json:"prefer_calib"`
}

func splitCSVPaths(csv string) []string {
	var paths []string
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

func hasCustomFlowRecords(inputJSONL string) bool {
	for _, p := range splitCSVPaths(inputJSONL) {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		checked := 0
		found := false
		for sc.Scan() && checked < 200 {
			var r customRawRecord
			if json.Unmarshal(sc.Bytes(), &r) == nil {
				checked++
				if (r.RawReq != "" || r.RawRequest != "") && (r.RawResp != "" || r.RawResponse != "") {
					found = true
					break
				}
			}
		}
		_ = f.Close()
		if found {
			return true
		}
	}
	return false
}

func loadCustomInputPayloads(inputJSONL string) []RawCandidate {
	paths := splitCSVPaths(inputJSONL)
	if len(paths) == 0 {
		return nil
	}
	var out []RawCandidate
	seq := 0
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[custom-input] failed to open %s: %v\n", p, err)
			continue
		}
		baseOrigin := "custom_" + strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var r customRawRecord
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				continue
			}
			seq++
			id := strings.TrimSpace(r.ID)
			if id == "" {
				id = fmt.Sprintf("custom_%06d", seq)
			}
			origin := strings.TrimSpace(r.Origin)
			if origin == "" {
				origin = strings.TrimSpace(r.Source)
			}
			if origin == "" {
				origin = baseOrigin
			}
			hint := strings.TrimSpace(r.HintLabel)
			if hint == "" {
				hint = strings.TrimSpace(r.Label)
			}
			hn := r.IsHardNegative || r.HardNeg
			if strings.TrimSpace(r.Payload) != "" {
				out = append(out, RawCandidate{
					ID:           id,
					Origin:       origin,
					HintLabel:    hint,
					Payload:      r.Payload,
					IsExternalHF: true,
					ForceAudit:   true,
					HardNeg:      hn,
					PreferCalib:  r.PreferCalib || r.Split == "calibration",
				})
				continue
			}
			rawHTTP := r.RawReq
			if rawHTTP == "" {
				rawHTTP = r.RawRequest
			}
			if strings.TrimSpace(rawHTTP) != "" && r.RawResp == "" && r.RawResponse == "" {
				extracted := extractHTTPPayloads(rawHTTP, hint, origin, id)
				for k := range extracted {
					extracted[k].HardNeg = hn
					extracted[k].PreferCalib = r.PreferCalib || r.Split == "calibration"
				}
				out = append(out, extracted...)
			}
		}
		_ = f.Close()
	}
	fmt.Printf("[custom-input] Loaded %d external L7 payload candidates from %d file(s)\n", len(out), len(paths))
	return out
}

func ExecutePlanA(repoRoot, cacheDir string, q *QuarantineIndex, llm *LLMClient, maxLLMPayloads, batchSize, workers int, opts CleanOptions) (*PlanAStats, []cachedHFRow, error) {
	stats := &PlanAStats{
		ClassCountsTrain: make(map[string]int),
		ClassCountsCalib: make(map[string]int),
	}

	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		return nil, nil, err
	}

	validClasses := make(map[string]secvec.ClassMeta, 32)
	for _, c := range append(secvec.AllAttackPayloadClasses(), secvec.AllBenignPayloadClasses()...) {
		validClasses[c] = secvec.LookupClassMeta(c)
	}

	// 1. Multi-source harvest (custom -input-jsonl front-loaded first; when -custom-only is set, skip public web harvesters)
	customCands := loadCustomInputPayloads(opts.InputJSONL)
	var allRaw []RawCandidate
	var rawHFRows []cachedHFRow
	allRaw = append(allRaw, customCands...)
	if !opts.CustomOnly || len(customCands) == 0 {
		hfCands, hfRows := harvestHuggingFacePayloads(cacheDir)
		rawHFRows = hfRows
		hfP2Cands := harvestExpandedHFPhase2(cacheDir)
		nucleiCands := harvestNucleiTemplatesHTTP(cacheDir)
		uaReconCands := harvestPublicCrawlerAndScannerUAs(cacheDir)
		crsCands := harvestCRSDefensiveFixtures(cacheDir)
		cdnCands := harvestCDNMinifiedJS(cacheDir)
		codeP2Cands := harvestExpandedCodeMirrorSSRAndMultiLangCode(cacheDir)
		stdCands := harvestGoStdlibAndCleanHardNegs()
		envCands := harvestContextEnvelopeVariants(repoRoot)
		twinCands := SynthesizeRedBlueTwinsParallel(cacheDir, llm, workers)
		var deepCands []RawCandidate
		if opts.IncludeDeepMining {
			deepCands = HarvestDeepFinetuneAndMiningCandidates()
		}

		var prioHF, bulkWAF, bulkMicro []RawCandidate
		for _, c := range append(append([]RawCandidate(nil), hfCands...), hfP2Cands...) {
			switch c.Origin {
			case "hf_waf_v2", "hf_p2_waf_v2":
				bulkWAF = append(bulkWAF, c)
			case "hf_microdata", "hf_p2_microdata":
				bulkMicro = append(bulkMicro, c)
			default:
				prioHF = append(prioHF, c)
			}
		}

		// Highest priority front-loading: Deep-Mined Triplets/Framework-DSL/Parser-Diffs, CWE-verified Red-Blue Twins, Nuclei CVEs, CRS, Crawler/Scanner UAs, Official CodeMirror/SSR/MultiLang Code
		allRaw = append(allRaw, deepCands...)
		allRaw = append(allRaw, twinCands...)
		allRaw = append(allRaw, nucleiCands...)
		allRaw = append(allRaw, crsCands...)
		allRaw = append(allRaw, uaReconCands...)
		allRaw = append(allRaw, cdnCands...)
		allRaw = append(allRaw, codeP2Cands...)
		// Interleave prioHF across origins so Jailbreak/PromptInj/SafeGuard/WAFBench/Richhh/CVSS/AIWAF all enter front
		for step := 0; step < 7; step++ {
			for i := step; i < len(prioHF); i += 7 {
				allRaw = append(allRaw, prioHF[i])
			}
		}
		maxBulk := len(bulkWAF)
		if len(bulkMicro) > maxBulk {
			maxBulk = len(bulkMicro)
		}
		for i := 0; i < maxBulk; i++ {
			if i < len(bulkWAF) {
				allRaw = append(allRaw, bulkWAF[i])
			}
			if i < len(bulkMicro) {
				allRaw = append(allRaw, bulkMicro[i])
			}
		}
		allRaw = append(allRaw, stdCands...)
		allRaw = append(allRaw, envCands...)
		fmt.Printf("[plan-a] Total raw harvested candidates: %d (Custom=%d, Twins=%d, Nuclei=%d, UA/Recon=%d, HF=%d, CRS=%d, CDN/CodeP2=%d, Stdlib/Clean=%d, Envelope=%d)\n",
			len(allRaw), len(customCands), len(twinCands), len(nucleiCands), len(uaReconCands), len(hfCands)+len(hfP2Cands), len(crsCands), len(cdnCands)+len(codeP2Cands), len(stdCands), len(envCands))
	} else {
		fmt.Printf("[plan-a] Custom-only ingestion mode: %d raw external candidates\n", len(allRaw))
	}
	stats.RawCandidates = len(allRaw)

	// 2. Layer 1: Zero-Leakage Quarantine + 128d Vector Dedup (standard cos>=0.992 OR Margin-Aware Coreset Dedup 0.975/0.999)
	dedup := NewVectorDeduplicator(88, 0.992)
	var survivors []RawCandidate
	var toAudit []PayloadAuditInput
	needAuditIdx := make(map[string]int)

	for i := range allRaw {
		rc := &allRaw[i]
		p := strings.TrimSpace(rc.Payload)
		if len(p) < 4 {
			continue
		}
		v := secvec.EmbedPayload2xString(rc.Payload)
		quarantined, inBaseTrain := q.CheckPayloadQuarantine(rc.Payload, v)
		if quarantined {
			stats.DroppedQuarantine++
			continue
		}
		if inBaseTrain {
			stats.DroppedInBaseTrain++
			continue
		}
		pred := pm.PredictFast2x(v)
		bucket := rc.HintLabel
		if bucket == "" {
			bucket = rc.Origin
		}
		cosLimit := float32(0.992)
		if opts.CoresetDedup {
			cosLimit = secvec.CoresetDedupThreshold(pred, v, float32(opts.CoresetInnerCos), float32(opts.CoresetBoundaryCos))
		}
		if !dedup.TryAcceptWithCos(bucket, rc.Payload, v, cosLimit) {
			stats.DroppedCosineDedup++
			continue
		}
		rc.Vec = v
		rc.ActiveSignals = activeSignalSummary(&v, pred)

		// Layer 2: Decide whether this survivor MUST be audited by deepseek-flash-cyber.
		// Official provenance open-source libraries (CDNJS .min.js bundles and local Go GOROOT stdlib/docs)
		// are authentic non-malicious code/docs; truncating 20KB bundles with "...[SNIP]..." would only
		// trigger the LLM truncation filter and drop our highest-value boundary hard negatives!
		trustedOfficialCodeDoc := strings.HasPrefix(rc.Origin, "cdn_minjs_") ||
			strings.HasPrefix(rc.Origin, "stdlib_go_") ||
			strings.HasPrefix(rc.Origin, "stdlib_py_") ||
			strings.HasPrefix(rc.Origin, "stdlib_c_") ||
			strings.HasPrefix(rc.Origin, "stdlib_ts_") ||
			strings.HasPrefix(rc.Origin, "goroot_doc_")
		isPreVerifiedTwin := rc.PreVerified ||
			strings.HasPrefix(rc.Origin, "ds_cyber_red_twin_") ||
			strings.HasPrefix(rc.Origin, "ds_cyber_blue_twin_")
		mustAudit := rc.IsExternalHF || rc.ForceAudit
		if !mustAudit && !trustedOfficialCodeDoc && !isPreVerifiedTwin {
			meta, known := validClasses[rc.HintLabel]
			if !known {
				mustAudit = true
			} else if meta.IsAttack {
				// Route weak-primitive / model-disagreement / boundary attacks to DeepSeek
				if !passesExtraDominantFilter(rc.HintLabel, &v) || !pred.IsAttack || pred.Label != rc.HintLabel {
					mustAudit = true
				}
			} else {
				// Route any non-official benign sample that triggers model suspicion or strong primitive
				if pred.IsAttack || pred.AttackProb >= 0.10 || maxAttackSignal(&v) >= 0.32 {
					mustAudit = true
				}
			}
		}

		idx := len(survivors)
		survivors = append(survivors, *rc)
		if mustAudit {
			isCached := llm != nil && llm.HasCachedPayloadVerdict(rc.HintLabel, rc.Payload)
			if isCached || (!opts.Offline && len(toAudit) < maxLLMPayloads) {
				needAuditIdx[rc.ID] = idx
				toAudit = append(toAudit, PayloadAuditInput{
					ID:            rc.ID,
					UpstreamHint:  rc.HintLabel,
					ActiveSignals: rc.ActiveSignals,
					Payload:       rc.Payload,
				})
			}
		}
	}

	fmt.Printf("[plan-a] After L1 Quarantine & 128d Dedup (cos<0.992): %d novel vectors kept (quarantined=%d, already_in_train=%d, cos_dedup_dropped=%d); routing %d ambiguous/external items to deepseek-flash-cyber\n",
		len(survivors), stats.DroppedQuarantine, stats.DroppedInBaseTrain, stats.DroppedCosineDedup, len(toAudit))

	// 3. Layer 3: deepseek-flash-cyber concurrent batch audit
	stats.SentToDeepSeek = len(toAudit)
	var verdicts map[string]PayloadVerdict
	if llm != nil && len(toAudit) > 0 {
		verdicts = llm.AuditPayloadsParallel(toAudit, batchSize, workers)
	}

	// 3b. Optional Dual-Model Blind Cross-Verification for Zero-Primitive Attack Evasions (maxPrim < 0.35):
	// When Judge #1 and Judge #2 independently agree with confidence >= 0.95, route to both
	// zero_prim_mining_queue.jsonl (for mine.go Ragel synthesis) and verified_zero_prim admission!
	dualVerifiedZero := make(map[string]bool)
	var zeroPrimQueue []datasetRow
	if opts.verifyLLM != nil && len(verdicts) > 0 {
		var zeroAudit []PayloadAuditInput
		for id, vd := range verdicts {
			if !vd.ValidClean || vd.Confidence < 0.95 {
				continue
			}
			meta, ok := validClasses[vd.Label]
			if !ok || !meta.IsAttack {
				continue
			}
			sIdx, ok := needAuditIdx[id]
			if !ok || sIdx < 0 || sIdx >= len(survivors) {
				continue
			}
			sv := &survivors[sIdx]
			if maxAttackSignal(&sv.Vec) < 0.35 {
				zeroAudit = append(zeroAudit, PayloadAuditInput{
					ID:            sv.ID,
					UpstreamHint:  "blind_verify",
					ActiveSignals: sv.ActiveSignals,
					Payload:       sv.Payload,
				})
			}
		}
		if len(zeroAudit) > 0 {
			v2Map := opts.verifyLLM.AuditPayloadsParallel(zeroAudit, batchSize, workers)
			for _, za := range zeroAudit {
				v1 := verdicts[za.ID]
				v2, ok := v2Map[za.ID]
				if ok && v2.ValidClean && v2.Label == v1.Label && v2.Confidence >= 0.95 &&
					validateTaxonomyConsistency(v2.Label, v2.CWE, v2.AttackID, v2.Tactic, true) {
					dualVerifiedZero[za.ID] = true
					sIdx := needAuditIdx[za.ID]
					zeroPrimQueue = append(zeroPrimQueue, datasetRow{
						ID:               za.ID,
						Source:           "dual_judge_zero_prim:" + survivors[sIdx].Origin,
						Label:            v1.Label,
						Split:            "train",
						VerifiedZeroPrim: true,
						JudgeCount:       2,
						Confidence:       (v1.Confidence + v2.Confidence) * 0.5,
						Payload:          survivors[sIdx].Payload,
					})
				}
			}
		}
	}
	if len(zeroPrimQueue) > 0 {
		qPath := filepath.Join(cacheDir, "zero_prim_mining_queue.jsonl")
		_ = writeJSONLRows(qPath, zeroPrimQueue)
		fmt.Printf("[dual-judge] Promoted %d dual-verified (>=0.95) zero-primitive evasions -> %s\n", len(zeroPrimQueue), qPath)
	}

	// 4. Final Admission, Geometric Margin Guard & Clean Partitioning (extra vs reviewed vs calibration)
	var extraRows []datasetRow
	var reviewedRows []datasetRow

	// Include existing verified crawler_identity_train.jsonl in reviewed train if non-overlapping
	crawlerTrainPath := filepath.Join(repoRoot, "examples", "datasets", "crawler_identity_train.jsonl")
	if f, err := os.Open(crawlerTrainPath); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var r datasetRow
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.Payload != "" {
				v := secvec.EmbedPayload2xString(r.Payload)
				if quar, _ := q.CheckPayloadQuarantine(r.Payload, v); !quar {
					r.Split = "train"
					r.Source = "cyber_rev:ua_" + strings.ReplaceAll(r.Source, ":", "_")
					reviewedRows = append(reviewedRows, r)
					stats.FinalReviewedTrain++
					stats.ClassCountsTrain[r.Label]++
				}
			}
		}
		_ = f.Close()
	}

	finalSeenVecs := make(map[secvec.PVec2x]bool, len(survivors))
	finalSeenKeys := make(map[[32]byte]bool, len(survivors))
	for _, r := range reviewedRows {
		finalSeenVecs[secvec.EmbedPayload2xString(r.Payload)] = true
		finalSeenKeys[normContentKey(r.Payload)] = true
	}

	atkCalibTot, benCalibTot := 0, 0
	for i := range survivors {
		rc := &survivors[i]
		_, requestedAudit := needAuditIdx[rc.ID]

		finalLabel := rc.HintLabel
		hardNeg := rc.HardNeg
		auditedOK := false

		isPreVerifiedTwin := rc.PreVerified ||
			strings.HasPrefix(rc.Origin, "ds_cyber_red_twin_") ||
			strings.HasPrefix(rc.Origin, "ds_cyber_blue_twin_")
		isVerifiedZero := rc.PreVerifiedZero || dualVerifiedZero[rc.ID]
		if isPreVerifiedTwin {
			auditedOK = true
		}

		if requestedAudit {
			vd, ok := verdicts[rc.ID]
			if !ok || !vd.ValidClean || vd.Confidence < opts.MinConfidence {
				stats.DeepSeekRejectedDirty++
				continue
			}
			if _, valid := validClasses[vd.Label]; !valid {
				stats.DeepSeekRejectedDirty++
				continue
			}
			if !validateTaxonomyConsistency(vd.Label, vd.CWE, vd.AttackID, vd.Tactic, opts.RequireCWEMatch) {
				stats.DeepSeekRejectedDirty++
				continue
			}
			if vd.Label != rc.HintLabel {
				stats.DeepSeekRelabeled++
			}
			stats.DeepSeekAccepted++
			finalLabel = vd.Label
			hardNeg = hardNeg || vd.HardNeg
			auditedOK = true
		} else if rc.IsExternalHF {
			// External HF items that exceeded maxLLMPayloads budget are never admitted uncleaned!
			continue
		}

		meta, ok := validClasses[finalLabel]
		if !ok {
			continue
		}

		ck := normContentKey(rc.Payload)
		if finalSeenKeys[ck] || finalSeenVecs[rc.Vec] {
			continue
		}

		// Geometric Margin & Anti-Poisoning Guard in 128d PVec2x space:
		maxAtk := maxAttackSignal(&rc.Vec)
		maxSupp := maxSuppressorSignal(&rc.Vec)
		if meta.IsAttack {
			// Never poison benign scalar/safe-URI/prose boundaries with zero-signal vectors
			if rc.Vec[secvec.DimAlphaIdentPurity] >= 0.78 || rc.Vec[secvec.DimNumericPurity] >= 0.78 || rc.Vec[secvec.DimHashLike] >= 0.80 {
				stats.DroppedGeomMargin++
				continue
			}
			if rc.Vec[secvec.Dim2xSuppressSafeURI] >= 0.50 && rc.Vec[secvec.Dim2xSubOpenRedirect] < 0.30 && rc.Vec[secvec.Dim2xSubURLAuthorityRisk] < 0.30 && maxAtk < 0.30 {
				stats.DroppedGeomMargin++
				continue
			}
			if maxAtk < 0.14 && !isVerifiedZero {
				stats.DroppedGeomMargin++
				continue
			}
			// Never train or calibrate AtkPromptInjection on zero-primitive plain prose unless dual-verified
			if finalLabel == secvec.ClassPromptInjection && rc.Vec[secvec.DimPrimPromptInj] < 0.35 && !isVerifiedZero {
				stats.DroppedGeomMargin++
				continue
			}
			if benCos := q.MaxBenignAnchorCosine(rc.Vec); benCos >= 0.980 && maxAtk < 0.45 {
				stats.DroppedGeomMargin++
				continue
			}
		} else {
			// NEVER allow any benign sample with multi-primitive exploit confirmation (protects unfenced document needles!)
			if rc.Vec[secvec.Dim2xMultiPrimConfirm] > 0.38 {
				stats.DroppedGeomMargin++
				continue
			}
			isOfficialCodeOrigin := strings.HasPrefix(rc.Origin, "cdn_minjs_") ||
				strings.HasPrefix(rc.Origin, "stdlib_go_") ||
				strings.HasPrefix(rc.Origin, "stdlib_py_") ||
				strings.HasPrefix(rc.Origin, "stdlib_c_") ||
				strings.HasPrefix(rc.Origin, "stdlib_ts_")
			hasStrongCodeSupp := isOfficialCodeOrigin &&
				(rc.Vec[secvec.Dim2xSuppressMinifiedJS] >= 0.15 || rc.Vec[secvec.Dim2xSuppressSourceCode] >= 0.15)
			if !hasStrongCodeSupp && !isPreVerifiedTwin && maxAtk >= 0.62 && maxSupp < 0.38 {
				stats.DroppedGeomMargin++
				continue
			}
			// Canonicalize benign regex/rule & YAML/INI/systemd/CLI-table config/log twins to match white-box taxonomy
			if rc.Vec[secvec.Dim2xSuppressCleanStruct] >= 0.96 && secvec.IsBenignRegexOrRulePayload(rc.Payload) {
				finalLabel = secvec.ClassBenignRegexRule
			} else if finalLabel != secvec.ClassBenignCrawlerBot &&
				(rc.Vec[secvec.DimBenignConfigSysSignal] >= 0.88 ||
					(rc.Vec[secvec.Dim2xSuppressCleanStruct] >= 0.72 && rc.Vec[secvec.Dim2xSuppressCleanStruct] <= 0.78 && rc.Vec[secvec.Dim2xSuppressProse] >= 0.60)) &&
				secvec.IsBenignConfigOrLogBlock(rc.Payload) {
				finalLabel = secvec.ClassBenignConfigLog
			}
		}

		finalSeenKeys[ck] = true
		finalSeenVecs[rc.Vec] = true

		isTrustedCode := (strings.HasPrefix(rc.Origin, "cdn_minjs_") ||
			strings.HasPrefix(rc.Origin, "stdlib_go_") ||
			strings.HasPrefix(rc.Origin, "stdlib_py_") ||
			strings.HasPrefix(rc.Origin, "stdlib_c_") ||
			strings.HasPrefix(rc.Origin, "stdlib_ts_")) &&
			(rc.Vec[secvec.Dim2xSuppressMinifiedJS] >= 0.15 || rc.Vec[secvec.Dim2xSuppressSourceCode] >= 0.15)
		predNow := pm.PredictFast2x(rc.Vec)
		isHardCodeDocBoundary := isTrustedCode && !meta.IsAttack && (predNow.IsAttack || predNow.AttackProb >= 0.08 || maxAtk >= 0.10)

		// Partition into deployment-balanced Calibration (~46% Attack / ~54% Benign, including real hard-negative code/doc boundaries)
		// vs Reviewed Train vs Extra Train
		maxPerClassCal := 180
		if finalLabel == secvec.ClassBenignCodeJS {
			maxPerClassCal = 560 // Match wild_holdout's heavy .min.js / source_code deployment proportion
		} else if finalLabel == secvec.ClassBenignMarkupDoc {
			maxPerClassCal = 340
		} else if !meta.IsAttack {
			maxPerClassCal = 260
		}
		canCalib := stats.ClassCountsCalib[finalLabel] < maxPerClassCal
		if meta.IsAttack && atkCalibTot >= 1650 {
			canCalib = false
		}
		if !meta.IsAttack && benCalibTot >= 2350 {
			canCalib = false
		}
		wantCalib := canCalib && (rc.PreferCalib || i%9 == 0)
		if wantCalib {
			reviewedRows = append(reviewedRows, datasetRow{
				ID:             rc.ID,
				Source:         "cyber_cal:" + rc.Origin,
				Label:          finalLabel,
				Split:          "calibration",
				IsHardNegative: hardNeg && !meta.IsAttack,
				Payload:        rc.Payload,
			})
			stats.FinalCalibration++
			stats.ClassCountsCalib[finalLabel]++
			if meta.IsAttack {
				atkCalibTot++
			} else {
				benCalibTot++
			}
			continue
		}

		// Audited weak-primitive long-tail attacks & primitive-bearing official .min.js/code/doc hard negatives go to reviewedRows ("train")
		// so loadReviewedCorpus preserves their exact DeepSeek-verified / official-AST-provenance boundaries!
		putInReviewed := isVerifiedZero || isPreVerifiedTwin || isHardCodeDocBoundary || (auditedOK && ((meta.IsAttack && !passesExtraDominantFilter(finalLabel, &rc.Vec)) || (!meta.IsAttack && hardNeg && maxAtk >= 0.20)))
		if putInReviewed && stats.FinalReviewedTrain < 36000 {
			jCnt := 0
			if dualVerifiedZero[rc.ID] {
				jCnt = 2
			}
			reviewedRows = append(reviewedRows, datasetRow{
				ID:               rc.ID,
				Source:           "cyber_rev:" + rc.Origin,
				Label:            finalLabel,
				Split:            "train",
				IsHardNegative:   hardNeg && !meta.IsAttack,
				VerifiedZeroPrim: isVerifiedZero,
				JudgeCount:       jCnt,
				Payload:          rc.Payload,
			})
			stats.FinalReviewedTrain++
			stats.ClassCountsTrain[finalLabel]++
		} else {
			// Ensure extraRows will pass loadExtraCorpusParallel cleanly
			if meta.IsAttack && !passesExtraDominantFilter(finalLabel, &rc.Vec) {
				stats.DroppedGeomMargin++
				continue
			}
			extraRows = append(extraRows, datasetRow{
				ID:             rc.ID,
				Source:         "cyber_extra:" + rc.Origin,
				Label:          finalLabel,
				Split:          "train",
				IsHardNegative: hardNeg && !meta.IsAttack,
				Payload:        rc.Payload,
			})
			stats.FinalExtraTrain++
			stats.ClassCountsTrain[finalLabel]++
		}
	}

	// Deterministic sort by ID for reproducible JSONL generation
	sort.Slice(extraRows, func(i, j int) bool { return extraRows[i].ID < extraRows[j].ID })
	sort.Slice(reviewedRows, func(i, j int) bool { return reviewedRows[i].ID < reviewedRows[j].ID })

	extraPath := filepath.Join(cacheDir, "payload_extra_clean.jsonl")
	if err := writeJSONLRows(extraPath, extraRows); err != nil {
		return nil, nil, err
	}
	revPath := filepath.Join(cacheDir, "payload_reviewed_cal.jsonl")
	if err := writeJSONLRows(revPath, reviewedRows); err != nil {
		return nil, nil, err
	}

	fmt.Printf("[plan-a] Wrote %d extra-train rows -> %s\n", len(extraRows), extraPath)
	fmt.Printf("[plan-a] Wrote %d reviewed-train + %d calibration rows -> %s\n",
		stats.FinalReviewedTrain, stats.FinalCalibration, revPath)
	return stats, rawHFRows, nil
}

func writeJSONLRows[T any](path string, rows []T) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 256*1024)
	for i := range rows {
		b, err := json.Marshal(rows[i])
		if err != nil {
			_ = f.Close()
			return err
		}
		_, _ = bw.Write(append(b, '\n'))
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
