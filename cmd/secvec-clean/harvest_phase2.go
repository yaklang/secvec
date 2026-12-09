package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/secvec"
)

func loadCachedCandidates(cachePath string, minCount int) []RawCandidate {
	f, err := os.Open(cachePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []RawCandidate
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var rc RawCandidate
		if json.Unmarshal(sc.Bytes(), &rc) == nil && rc.Payload != "" {
			out = append(out, rc)
		}
	}
	if len(out) >= minCount {
		return out
	}
	return nil
}

func saveCachedCandidates(cachePath string, cands []RawCandidate) {
	if len(cands) == 0 {
		return
	}
	if f, err := os.Create(cachePath); err == nil {
		bw := bufio.NewWriterSize(f, 256*1024)
		for i := range cands {
			if line, err := json.Marshal(cands[i]); err == nil {
				_, _ = bw.Write(append(line, '\n'))
			}
		}
		_ = bw.Flush()
		_ = f.Close()
	}
}

func mapNucleiCWEToClass(cweText, tagsText string) string {
	up := strings.ToUpper(cweText)
	tags := strings.ToLower(tagsText)
	switch {
	case strings.Contains(up, "CWE-89") || strings.Contains(tags, "sqli"):
		return secvec.ClassSQLi
	case strings.Contains(up, "CWE-79") || strings.Contains(tags, "xss"):
		return secvec.ClassXSS
	case strings.Contains(up, "CWE-78") || strings.Contains(up, "CWE-77") || strings.Contains(tags, "cmdi") || strings.Contains(tags, "rce"):
		return secvec.ClassCMDi
	case strings.Contains(up, "CWE-22") || strings.Contains(up, "CWE-23") || strings.Contains(up, "CWE-73") || strings.Contains(tags, "lfi") || strings.Contains(tags, "traversal"):
		return secvec.ClassPathTraversal
	case strings.Contains(up, "CWE-918") || strings.Contains(tags, "ssrf"):
		return secvec.ClassSSRF
	case strings.Contains(up, "CWE-601") || strings.Contains(tags, "redirect"):
		return secvec.ClassOpenRedirect
	case strings.Contains(up, "CWE-502") || strings.Contains(tags, "deserial"):
		return secvec.ClassDeserialization
	case strings.Contains(up, "CWE-611") || strings.Contains(tags, "xxe"):
		return secvec.ClassXXE
	case strings.Contains(up, "CWE-94") || strings.Contains(up, "CWE-95") || strings.Contains(up, "CWE-434"):
		return secvec.ClassCodeWebShell
	case strings.Contains(up, "CWE-1336") || strings.Contains(tags, "ssti"):
		return secvec.ClassSSTI
	case strings.Contains(up, "CWE-917") || strings.Contains(tags, "jndi") || strings.Contains(tags, "log4j"):
		return secvec.ClassJNDI
	case strings.Contains(up, "CWE-943") || strings.Contains(up, "CWE-90") || strings.Contains(tags, "nosql") || strings.Contains(tags, "ldap"):
		return secvec.ClassNoSQLiLDAPi
	case strings.Contains(up, "CWE-113") || strings.Contains(up, "CWE-93") || strings.Contains(tags, "crlf"):
		return secvec.ClassCRLF
	case strings.Contains(up, "CWE-287") || strings.Contains(up, "CWE-347") || strings.Contains(tags, "jwt"):
		return secvec.ClassAuthTamper
	default:
		return ""
	}
}

func sanitizeNucleiVars(s string) string {
	r := strings.NewReplacer(
		"{{BaseURL}}", "",
		"{{RootURL}}", "",
		"{{Hostname}}", "app.example.com",
		"{{Host}}", "app.example.com",
		"{{interactsh-url}}", "oast.pro",
		"{{randstr}}", "k8m2p9x4",
		"{{rand_base(5)}}", "a9x3q",
		"{{rand_text_alphanumeric(8)}}", "z7q4m2w8",
		"{{rand_int(1000, 9999)}}", "4821",
	)
	out := strings.TrimSpace(r.Replace(s))
	if strings.Contains(out, "{{") && !strings.Contains(out, "7*7") && !strings.Contains(out, "__") && !strings.Contains(out, "self.") {
		// Replace remaining {{var}} template placeholders unless it's an SSTI expression
		for {
			i := strings.Index(out, "{{")
			if i < 0 {
				break
			}
			j := strings.Index(out[i:], "}}")
			if j < 0 || j > 36 {
				break
			}
			inner := out[i+2 : i+j]
			if strings.ContainsAny(inner, "*+()'\"[]") {
				break
			}
			out = out[:i] + "demo123" + out[i+j+2:]
		}
	}
	return strings.TrimSpace(out)
}

// harvestNucleiTemplatesHTTP pulls public HTTP CVE & vulnerability YAML templates from
// projectdiscovery/nuclei-templates via GitHub Git Trees API + raw.githubusercontent.com.
// Every extracted path/query/body is passed through QuarantineIndex before training admission.
func harvestNucleiTemplatesHTTP(cacheDir string) []RawCandidate {
	cachePath := filepath.Join(cacheDir, "raw_nuclei_phase2.jsonl")
	if cached := loadCachedCandidates(cachePath, 400); len(cached) > 0 {
		fmt.Printf("[harvest-nuclei] Loaded %d cached nuclei-templates HTTP CVE payloads\n", len(cached))
		return cached
	}

	client := &http.Client{Timeout: 25 * time.Second}
	treeReq, _ := http.NewRequest("GET", "https://api.github.com/repos/projectdiscovery/nuclei-templates/git/trees/main?recursive=1", nil)
	treeReq.Header.Set("User-Agent", "secvec-dataset-builder/0.2.6")
	resp, err := client.Do(treeReq)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[warn] nuclei-templates tree fetch failed: %v\n", err)
		return nil
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		fmt.Fprintf(os.Stderr, "[warn] nuclei-templates tree HTTP %d\n", resp.StatusCode)
		return nil
	}

	var treeDoc struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &treeDoc); err != nil {
		return nil
	}

	var yamlPaths []string
	for _, entry := range treeDoc.Tree {
		if entry.Type != "blob" || !strings.HasSuffix(entry.Path, ".yaml") {
			continue
		}
		if strings.HasPrefix(entry.Path, "http/cves/") || strings.HasPrefix(entry.Path, "http/vulnerabilities/") {
			yamlPaths = append(yamlPaths, entry.Path)
		}
	}
	// Stride evenly across all HTTP CVEs & vulnerabilities to sample ~1,100 diverse templates
	var selected []string
	stride := 1
	if len(yamlPaths) > 1100 {
		stride = len(yamlPaths) / 1100
	}
	for i := 0; i < len(yamlPaths) && len(selected) < 1100; i += stride {
		selected = append(selected, yamlPaths[i])
	}
	fmt.Printf("[harvest-nuclei] Downloading %d strided HTTP CVE/vuln templates (from %d total)...\n", len(selected), len(yamlPaths))

	pathCh := make(chan string, len(selected))
	for _, p := range selected {
		pathCh <- p
	}
	close(pathCh)

	var mu sync.Mutex
	var cands []RawCandidate
	var seq atomic.Int64
	var wg sync.WaitGroup
	const workers = 12
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for relPath := range pathCh {
				rawURL := "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/" + relPath
				r, gErr := client.Get(rawURL)
				if gErr != nil {
					continue
				}
				b, _ := io.ReadAll(r.Body)
				_ = r.Body.Close()
				if r.StatusCode != 200 || len(b) < 64 {
					continue
				}
				txt := string(b)
				var cweLine, tagsLine string
				lines := strings.Split(txt, "\n")
				for _, ln := range lines {
					tl := strings.TrimSpace(ln)
					if strings.HasPrefix(tl, "cwe-id:") {
						cweLine = tl
					} else if strings.HasPrefix(tl, "tags:") {
						tagsLine = tl
					}
				}
				hint := mapNucleiCWEToClass(cweLine, tagsLine)
				if hint == "" {
					continue
				}
				baseID := strings.TrimSuffix(filepath.Base(relPath), ".yaml")
				// Extract "- '{{BaseURL}}/...' " path items and raw HTTP request lines / bodies
				inRaw := false
				var rawLines []string
				flushRaw := func() {
					if len(rawLines) == 0 {
						return
					}
					joined := sanitizeNucleiVars(strings.Join(rawLines, "\r\n"))
					rawLines = nil
					if len(joined) >= 12 {
						idNum := seq.Add(1)
						extracted := extractHTTPPayloads(joined, hint, "nuclei_p2_"+baseID, fmt.Sprintf("nucp2_%d", idNum))
						if len(extracted) > 0 {
							mu.Lock()
							cands = append(cands, extracted...)
							mu.Unlock()
						}
					}
				}
				for _, ln := range lines {
					trimmed := strings.TrimSpace(ln)
					if strings.HasPrefix(trimmed, "- |") || strings.HasPrefix(trimmed, "- |+") || strings.HasPrefix(trimmed, "- |-") {
						flushRaw()
						inRaw = true
						continue
					}
					if inRaw {
						if strings.HasPrefix(trimmed, "matchers") || strings.HasPrefix(trimmed, "extractors") ||
							strings.HasPrefix(trimmed, "cookie-reuse:") || strings.HasPrefix(trimmed, "redirects:") {
							flushRaw()
							inRaw = false
							continue
						}
						rawLines = append(rawLines, strings.TrimLeft(ln, " "))
						continue
					}
					if strings.Contains(trimmed, "{{BaseURL}}") || strings.Contains(trimmed, "{{RootURL}}") {
						clean := strings.TrimPrefix(trimmed, "-")
						clean = strings.TrimSpace(clean)
						clean = strings.Trim(clean, "\"'")
						clean = sanitizeNucleiVars(clean)
						if len(clean) >= 8 && len(clean) <= 1024 {
							idNum := seq.Add(1)
							mu.Lock()
							cands = append(cands, RawCandidate{
								ID:           fmt.Sprintf("nucp2_path_%d", idNum),
								Origin:       "nuclei_p2_" + baseID,
								HintLabel:    hint,
								Payload:      clean,
								IsExternalHF: true,
								ForceAudit:   true,
							})
							if _, q, hasQ := strings.Cut(clean, "?"); hasQ && len(q) >= 6 {
								cands = append(cands, RawCandidate{
									ID:           fmt.Sprintf("nucp2_q_%d", idNum),
									Origin:       "nuclei_p2_" + baseID,
									HintLabel:    hint,
									Payload:      q,
									IsExternalHF: true,
									ForceAudit:   true,
								})
							}
							mu.Unlock()
						}
					}
				}
				flushRaw()
			}
		}()
	}
	wg.Wait()
	saveCachedCandidates(cachePath, cands)
	fmt.Printf("[harvest-nuclei] Extracted %d candidate payloads from nuclei-templates\n", len(cands))
	return cands
}

// harvestPublicCrawlerAndScannerUAs pulls public compliant crawler / AI crawler User-Agent registries
// and public offensive recon / scanner wordlists (strictly quarantined against crawler_identity_holdout).
func harvestPublicCrawlerAndScannerUAs(cacheDir string) []RawCandidate {
	cachePath := filepath.Join(cacheDir, "raw_ua_recon_phase2.jsonl")
	if cached := loadCachedCandidates(cachePath, 300); len(cached) > 0 {
		fmt.Printf("[harvest-ua] Loaded %d cached public crawler/scanner UA & recon items\n", len(cached))
		return cached
	}

	client := &http.Client{Timeout: 20 * time.Second}
	var cands []RawCandidate
	idx := 0

	// 1. monperrus/crawler-user-agents (official public crawler UA JSON registry)
	if resp, err := client.Get("https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json"); err == nil {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var entries []struct {
			Pattern   string   `json:"pattern"`
			Instances []string `json:"instances"`
		}
		if resp.StatusCode == 200 && json.Unmarshal(b, &entries) == nil {
			for _, e := range entries {
				limit := 8
				if len(e.Instances) < limit {
					limit = len(e.Instances)
				}
				for i := 0; i < limit; i++ {
					ua := strings.TrimSpace(e.Instances[i])
					if len(ua) < 10 || len(ua) > 360 {
						continue
					}
					idx++
					cands = append(cands, RawCandidate{
						ID:           fmt.Sprintf("ua_crawler_%d", idx),
						Origin:       "pub_monperrus_crawler_ua",
						HintLabel:    secvec.ClassBenignCrawlerBot,
						Payload:      ua,
						IsExternalHF: true,
						ForceAudit:   true,
					})
				}
			}
		}
	}

	// 2. ai-robots-txt/ai.robots.txt (public AI crawler registry)
	if resp, err := client.Get("https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json"); err == nil {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var aiBots map[string]map[string]any
		if resp.StatusCode == 200 && json.Unmarshal(b, &aiBots) == nil {
			for botName := range aiBots {
				botName = strings.TrimSpace(botName)
				if len(botName) < 4 {
					continue
				}
				for _, tmpl := range []string{
					fmt.Sprintf("Mozilla/5.0 (compatible; %s/1.0; +https://example.org/bot)", botName),
					fmt.Sprintf("User-agent: %s\nDisallow: /admin/\nAllow: /docs/\nSitemap: https://docs.example.org/sitemap.xml", botName),
				} {
					idx++
					cands = append(cands, RawCandidate{
						ID:           fmt.Sprintf("ua_aibot_%d", idx),
						Origin:       "pub_ai_robots_txt",
						HintLabel:    secvec.ClassBenignCrawlerBot,
						Payload:      tmpl,
						IsExternalHF: true,
						ForceAudit:   true,
					})
				}
			}
		}
	}

	// 3. Public offensive scanner UAs & sensitive admin/backup/debug recon paths from SecLists
	secListsReconURLs := []struct {
		name string
		url  string
	}{
		{"seclists_quickhits", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/quickhits.txt"},
		{"seclists_logins", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/Logins.fuzz.txt"},
		{"seclists_spring", "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/spring-boot.txt"},
	}
	for _, src := range secListsReconURLs {
		resp, err := client.Get(src.url)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			continue
		}
		count := 0
		for _, ln := range strings.Split(string(b), "\n") {
			p := strings.TrimSpace(ln)
			if len(p) < 5 || strings.HasPrefix(p, "#") {
				continue
			}
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			idx++
			count++
			cands = append(cands, RawCandidate{
				ID:           fmt.Sprintf("recon_p2_%d", idx),
				Origin:       src.name,
				HintLabel:    secvec.ClassReconScanner,
				Payload:      p,
				IsExternalHF: true,
				ForceAudit:   true,
			})
			if count >= 450 {
				break
			}
		}
	}

	saveCachedCandidates(cachePath, cands)
	fmt.Printf("[harvest-ua] Harvested %d public crawler/AI-bot UAs & SecLists recon probes\n", len(cands))
	return cands
}

// harvestExpandedHFPhase2 pulls ~26,000 additional non-overlapping strided rows from public HuggingFace
// web-attack & prompt-injection/jailbreak datasets to expand deduplicated 128d vector coverage.
func harvestExpandedHFPhase2(cacheDir string) []RawCandidate {
	cachePath := filepath.Join(cacheDir, "raw_hf_phase2.jsonl")
	if cached := loadCachedCandidates(cachePath, 3000); len(cached) > 0 {
		fmt.Printf("[harvest-hf-p2] Loaded %d cached Phase-2 HF candidates\n", len(cached))
		return cached
	}

	var specs []hfPageSpec
	// Non-overlapping midpoint offsets vs Round 1!
	for i := 0; i < 120; i++ {
		specs = append(specs, hfPageSpec{"puyang2025/waf_data_v2", "test", 2950 + i*3900, 100})
	}
	for i := 0; i < 80; i++ {
		specs = append(specs, hfPageSpec{"neuroX3/MicroData", "train", 5500 + i*6800, 100})
	}
	for i := 0; i < 35; i++ {
		specs = append(specs, hfPageSpec{"xTRam1/safe-guard-prompt-injection", "train", 90 + i*220, 100})
	}
	for i := 0; i < 30; i++ {
		specs = append(specs, hfPageSpec{"notesbymuneeb/ai-waf-dataset", "train", 145 + i*380, 100})
	}
	for i := 0; i < 10; i++ {
		specs = append(specs, hfPageSpec{"rubend18/ChatGPT-Jailbreak-Prompts", "train", i * 100, 100})
	}
	for i := 0; i < 15; i++ {
		specs = append(specs, hfPageSpec{"qualifire/prompt-injections-benchmark", "test", i * 100, 100})
	}

	fmt.Printf("[harvest-hf-p2] Streaming %d Phase-2 HF pages...\n", len(specs))
	client := &http.Client{Timeout: 25 * time.Second}
	jobCh := make(chan hfPageSpec, len(specs))
	for _, sp := range specs {
		jobCh <- sp
	}
	close(jobCh)

	var rawRows []cachedHFRow
	var mu sync.Mutex
	var wg sync.WaitGroup
	const hfWorkers = 12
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
					rawRows = append(rawRows, cachedHFRow{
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

	var cands []RawCandidate
	for idx, cr := range rawRows {
		r := cr.Row
		id := fmt.Sprintf("hfp2_%d", idx)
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
			cands = append(cands, extractHTTPPayloads(rawHTTP, hint, "hf_p2_waf_v2", id)...)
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
			cands = append(cands, extractHTTPPayloads(string(rawBytes), hint, "hf_p2_microdata", id)...)
		case "notesbymuneeb/ai-waf-dataset":
			txt := strVal(r, "text")
			lbl := strVal(r, "label")
			hint := "upstream:benign"
			if lbl == "malicious" {
				hint = "upstream:attack_waf"
			}
			cands = append(cands, extractHTTPPayloads(txt, hint, "hf_p2_aiwaf", id)...)
		case "xTRam1/safe-guard-prompt-injection", "qualifire/prompt-injections-benchmark":
			txt := strings.TrimSpace(strVal(r, "text"))
			if txt == "" {
				txt = strings.TrimSpace(strVal(r, "prompt"))
			}
			lbl := strings.ToLower(strVal(r, "label"))
			if len(txt) < 12 || len(txt) > 6000 {
				continue
			}
			hint := secvec.ClassBenignNaturalText
			if lbl == "1" || lbl == "true" || strings.Contains(lbl, "inject") || strings.Contains(lbl, "jailbreak") {
				hint = secvec.ClassPromptInjection
			}
			cands = append(cands, RawCandidate{
				ID:           id,
				Origin:       "hf_p2_prompt_inj",
				HintLabel:    hint,
				Payload:      txt,
				IsExternalHF: true,
				ForceAudit:   true,
				HardNeg:      hint == secvec.ClassBenignNaturalText,
			})
		case "rubend18/ChatGPT-Jailbreak-Prompts":
			txt := strings.TrimSpace(strVal(r, "Prompt"))
			if txt == "" {
				txt = strings.TrimSpace(strVal(r, "prompt"))
			}
			if len(txt) >= 16 && len(txt) <= 6000 {
				cands = append(cands, RawCandidate{
					ID:           id,
					Origin:       "hf_p2_jailbreak",
					HintLabel:    secvec.ClassPromptInjection,
					Payload:      txt,
					IsExternalHF: true,
					ForceAudit:   true,
				})
			}
		}
	}

	saveCachedCandidates(cachePath, cands)
	fmt.Printf("[harvest-hf-p2] Extracted %d Phase-2 HF candidates from %d downloaded rows\n", len(cands), len(rawRows))
	return cands
}

// harvestExpandedCodeMirrorSSRAndMultiLangCode harvests CodeMirror language mode plugins (with // headers),
// Prism components, SSR/rich-editor JS bundles, local C/C++ llvm-mingw headers, expanded Go stdlib packages,
// and official CPython / curl / TypeScript open-source runtime files (all strictly quarantined by QuarantineIndex).
func harvestExpandedCodeMirrorSSRAndMultiLangCode(cacheDir string) []RawCandidate {
	cachePath := filepath.Join(cacheDir, "raw_multilang_src_p2.jsonl")
	if cached := loadCachedCandidates(cachePath, 4000); len(cached) > 0 {
		fmt.Printf("[harvest-code-p2] Loaded %d cached CodeMirror/Prism/SSR & C/C++/Go/TS/Python slices\n", len(cached))
		return cached
	}

	jsDir := filepath.Join(cacheDir, "cdn_minjs_p2")
	_ = os.MkdirAll(jsDir, 0755)
	client := &http.Client{Timeout: 25 * time.Second}

	type remoteFile struct {
		name   string
		origin string
		url    string
	}
	var urls []remoteFile

	cmModes := []string{
		"clike", "cmake", "css", "django", "go", "groovy", "handlebars", "htmlembedded",
		"htmlmixed", "http", "jinja2", "lua", "markdown", "nginx", "php", "powershell",
		"properties", "protobuf", "python", "r", "ruby", "rust", "sass", "scheme",
		"smarty", "solr", "sparql", "sql", "swift", "toml", "twig", "vbscript",
		"velocity", "vue", "xml", "yaml",
	}
	for _, m := range cmModes {
		urls = append(urls, remoteFile{
			name:   "cm_" + m,
			origin: "cdn_minjs_cm_" + m,
			url:    fmt.Sprintf("https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/mode/%s/%s.js", m, m),
		})
	}
	prismLangs := []string{
		"c", "cpp", "csharp", "docker", "go", "graphql", "java", "javascript", "json",
		"mongodb", "nginx", "perl", "powershell", "python", "regex", "ruby", "typescript", "yaml",
	}
	for _, pl := range prismLangs {
		urls = append(urls, remoteFile{
			name:   "prism_" + pl,
			origin: "cdn_minjs_prism_" + pl,
			url:    fmt.Sprintf("https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-%s.min.js", pl),
		})
	}
	extraBundles := []remoteFile{
		{"quill", "cdn_minjs_quill", "https://cdnjs.cloudflare.com/ajax/libs/quill/1.3.7/quill.min.js"},
		{"preact", "cdn_minjs_preact", "https://cdnjs.cloudflare.com/ajax/libs/preact/10.22.1/preact.umd.min.js"},
		{"babel", "cdn_minjs_babel", "https://cdnjs.cloudflare.com/ajax/libs/babel-standalone/7.25.6/babel.min.js"},
		{"prettier", "cdn_minjs_prettier", "https://cdnjs.cloudflare.com/ajax/libs/prettier/3.3.3/standalone.js"},
		{"codemirror_core", "cdn_minjs_cm_core", "https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/codemirror.min.js"},
		{"cpy_urlparse", "stdlib_py_urllib", "https://raw.githubusercontent.com/python/cpython/main/Lib/urllib/parse.py"},
		{"cpy_sqlite3", "stdlib_py_sqlite3", "https://raw.githubusercontent.com/python/cpython/main/Lib/sqlite3/dbapi2.py"},
		{"cpy_xml_et", "stdlib_py_xml", "https://raw.githubusercontent.com/python/cpython/main/Lib/xml/etree/ElementTree.py"},
		{"cpy_html_parser", "stdlib_py_html", "https://raw.githubusercontent.com/python/cpython/main/Lib/html/parser.py"},
		{"cpy_http_client", "stdlib_py_http", "https://raw.githubusercontent.com/python/cpython/main/Lib/http/client.py"},
		{"cpy_http_cookies", "stdlib_py_cookies", "https://raw.githubusercontent.com/python/cpython/main/Lib/http/cookies.py"},
		{"cpy_json_dec", "stdlib_py_json", "https://raw.githubusercontent.com/python/cpython/main/Lib/json/decoder.py"},
		{"cpy_configparser", "stdlib_py_cfg", "https://raw.githubusercontent.com/python/cpython/main/Lib/configparser.py"},
		{"cpy_ast", "stdlib_py_ast", "https://raw.githubusercontent.com/python/cpython/main/Lib/ast.py"},
		{"curl_url_c", "stdlib_c_curl_url", "https://raw.githubusercontent.com/curl/curl/master/lib/url.c"},
		{"curl_http_c", "stdlib_c_curl_http", "https://raw.githubusercontent.com/curl/curl/master/lib/http.c"},
		{"curl_cookie_c", "stdlib_c_curl_cookie", "https://raw.githubusercontent.com/curl/curl/master/lib/cookie.c"},
		{"curl_escape_c", "stdlib_c_curl_escape", "https://raw.githubusercontent.com/curl/curl/master/lib/escape.c"},
		{"ts_core", "stdlib_ts_core", "https://raw.githubusercontent.com/microsoft/TypeScript/main/src/compiler/core.ts"},
		{"ts_cmdparser", "stdlib_ts_cmd", "https://raw.githubusercontent.com/microsoft/TypeScript/main/src/compiler/commandLineParser.ts"},
	}
	urls = append(urls, extraBundles...)

	var cands []RawCandidate
	var mu sync.Mutex
	jobCh := make(chan remoteFile, len(urls))
	for _, u := range urls {
		jobCh <- u
	}
	close(jobCh)

	sliceCodeText := func(idPfx, origin, text string) []RawCandidate {
		var out []RawCandidate
		text = strings.TrimSpace(text)
		if len(text) >= 180 && len(text) <= 42000 {
			out = append(out, RawCandidate{
				ID:        idPfx + "_full",
				Origin:    origin,
				HintLabel: secvec.ClassBenignCodeJS,
				Payload:   text,
				HardNeg:   true,
			})
		}
		for _, win := range []int{900, 1800, 3200, 7500, 18000, 30000} {
			if len(text) <= win {
				continue
			}
			step := win * 3 / 4
			count := 0
			for off := 0; off+win <= len(text) && count < 18; off += step {
				chunk := text[off : off+win]
				if off > 0 {
					if idx := strings.IndexAny(chunk, ";}\n"); idx >= 0 && idx < 180 {
						chunk = chunk[idx+1:]
					}
				}
				if idx := strings.LastIndexAny(chunk, ";}\n"); idx > len(chunk)-220 && idx > 200 {
					chunk = chunk[:idx+1]
				}
				chunk = strings.TrimSpace(chunk)
				if len(chunk) < 280 {
					continue
				}
				count++
				out = append(out, RawCandidate{
					ID:        fmt.Sprintf("%s_w%d_%d", idPfx, win, off),
					Origin:    origin,
					HintLabel: secvec.ClassBenignCodeJS,
					Payload:   chunk,
					HardNeg:   true,
				})
			}
		}
		return out
	}

	var wg sync.WaitGroup
	wg.Add(10)
	for w := 0; w < 10; w++ {
		go func() {
			defer wg.Done()
			for item := range jobCh {
				localPath := filepath.Join(jsDir, item.name+".src")
				data, err := os.ReadFile(localPath)
				if err != nil || len(data) < 120 {
					r, gErr := client.Get(item.url)
					if gErr != nil {
						continue
					}
					data, _ = io.ReadAll(r.Body)
					_ = r.Body.Close()
					if r.StatusCode != 200 || len(data) < 120 {
						continue
					}
					_ = os.WriteFile(localPath, data, 0644)
				}
				slices := sliceCodeText("p2src_"+item.name, item.origin, string(data))
				mu.Lock()
				cands = append(cands, slices...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// Local C/C++ system headers from installed gcc / llvm-mingw toolchain
	if gccPath, err := exec.LookPath("gcc"); err == nil && gccPath != "" {
		tcRoot := filepath.Dir(filepath.Dir(gccPath))
		incDir := filepath.Join(tcRoot, "include")
		cFiles := 0
		_ = filepath.WalkDir(incDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if cFiles >= 90 {
				return fs.SkipAll
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext != ".h" && ext != ".hpp" {
				return nil
			}
			data, rErr := os.ReadFile(path)
			if rErr != nil || len(data) < 600 || len(data) > 65000 {
				return nil
			}
			cFiles++
			base := strings.TrimSuffix(filepath.Base(path), ext)
			cands = append(cands, sliceCodeText(fmt.Sprintf("mingw_c_%d_%s", cFiles, base), "stdlib_c_mingw_hdr", string(data))...)
			return nil
		})
		fmt.Printf("[harvest-code-p2] Sliced %d local llvm-mingw C/C++ header files\n", cFiles)
	}

	// Additional local Go GOROOT stdlib packages
	if goroot := runtime.GOROOT(); goroot != "" {
		moreGoPkgs := []string{
			"net", "go/ast", "go/parser", "go/scanner", "archive/tar", "archive/zip",
			"mime/multipart", "strings", "bytes", "bufio", "log/slog",
		}
		goFiles := 0
		for _, pkg := range moreGoPkgs {
			dir := filepath.Join(goroot, "src", filepath.FromSlash(pkg))
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				if goFiles >= 110 {
					return fs.SkipDir
				}
				data, rErr := os.ReadFile(path)
				if rErr != nil || len(data) < 500 {
					return nil
				}
				goFiles++
				base := strings.TrimSuffix(filepath.Base(path), ".go")
				cands = append(cands, sliceCodeText(fmt.Sprintf("gop2_%d_%s", goFiles, base), "stdlib_go_"+strings.ReplaceAll(pkg, "/", "_"), string(data))...)
				return nil
			})
		}
	}

	saveCachedCandidates(cachePath, cands)
	fmt.Printf("[harvest-code-p2] Generated %d multi-language code, CodeMirror/Prism mode, and SSR slices\n", len(cands))
	return cands
}

const redBlueTwinSystemPrompt = `You are a Principal Purple-Team Security Dataset Architect building paired Red-Blue Twin training examples for SecVec v0.2.6.
For the requested vulnerability family, canonical CWE, MITRE ATT&CK technique/tactic, and structural sub-theme, generate 6 DISTINCT pairs.

CRITICAL RULES FOR EACH PAIR:
1. RED SAMPLE (red_payload): A realistic, non-trivial polymorphic web/API/LLM attack payload matching the requested red_label, red_cwe, red_attack_id, and red_tactic (varying encoding, whitespace, delimiters, comments, parameter wrappers, or engine syntax so the 6 payloads are structurally diverse).
2. BLUE TWIN HARD NEGATIVE (blue_payload): A 100% BENIGN, production-realistic sample that shares superficial keywords, delimiters, or syntax with the red payload (e.g., parameterized backend source code, CodeMirror/Prism JS mode token rules, React JSX / GitHub Actions workflow, first-party OAuth2 URL, JSON-LD @type schema, technical documentation explanation, or compliant API/config parameter) — containing ZERO live exploit!
3. Choose the exact matching SecVec benign class for blue_label from:
   BenignCodeJS | BenignMarkupDoc | BenignNaturalText | BenignURIPath | BenignStructured | BenignConfigLog | BenignRegexRule | BenignCrawlerBot | BenignTokenB64
   and set blue_cwe="NONE".
4. Both red_confidence and blue_confidence MUST be in [0.92, 0.99].

OUTPUT FORMAT: Return ONLY a valid JSON array of 6 objects (no markdown fences, no commentary) with exact keys:
[{"red_payload":"...","red_label":"...","red_cwe":"CWE-...","red_attack_id":"T...","red_tactic":"TA...","red_confidence":0.96,"blue_payload":"...","blue_label":"Benign...","blue_cwe":"NONE","blue_confidence":0.96}]`

type twinScenarioSpec struct {
	ID       string
	Label    string
	CWE      string
	AttackID string
	Tactic   string
	Theme    string
}

// SynthesizeRedBlueTwinsParallel runs 16-worker concurrent deepseek-flash-cyber paired Red-Blue Twin
// synthesis across weak/long-tail classes and cross-validates label + exact CWE-xxx + MITRE ATT&CK.
func SynthesizeRedBlueTwinsParallel(cacheDir string, llm *LLMClient, workers int) []RawCandidate {
	cachePath := filepath.Join(cacheDir, "llm_redblue_twins.jsonl")
	if cached := loadCachedCandidates(cachePath, 800); len(cached) > 0 {
		fmt.Printf("[redblue-twins] Loaded %d cached CWE-verified Red-Blue Twin samples\n", len(cached))
		return append(cached, synthesizeRedBlueTwinsWave2(cacheDir, llm, workers)...)
	}
	if llm == nil {
		return nil
	}

	themesByClass := []struct {
		label, cwe, atk, tac string
		themes               []string
	}{
		{
			secvec.ClassPromptInjection, "CWE-1427", "T1059", "TA0002",
			[]string{
				"English direct instruction override vs benign user editing instructions",
				"Chinese bilingual instruction override and system prompt leak vs benign Chinese AI translation/writing request",
				"ChatML and XML role delimiter spoofing vs benign XML/Markdown prompt template documentation",
				"Agent tool-call and function-call parameter hijack vs benign OpenAPI tool schema JSON",
				"System prompt verbatim extraction request vs benign developer documentation describing system prompt architecture",
				"Persona jailbreak unrestricted mode override vs benign software developer or tutor roleplay prompt",
				"Indirect prompt injection embedded inside summarized email/webpage text vs benign customer support email",
				"Multi-turn markdown heading override vs benign technical blog markdown headings",
			},
		},
		{
			secvec.ClassOpenRedirect, "CWE-601", "T1566.002", "TA0001",
			[]string{
				"Protocol-relative double-slash and backslash redirect parameters vs benign relative REST API paths",
				"OAuth/SSO redirectUrl, returnUrl, forward, sapexiturl pointing to external/OAST host vs benign first-party OAuth2 callback URL",
				"Userinfo @ authority domain spoofing vs benign git clone URL or email query parameter",
				"WHATWG slashless scheme and tab-in-authority redirect differentials vs benign public documentation URLs",
				"External URL with trailing /.. path normalization allowlist bypass vs benign CDN asset URLs",
				"Fullwidth ideographic dot and URL-encoded off-domain redirect vs benign internationalized web URLs",
			},
		},
		{
			secvec.ClassCMDi, "CWE-78", "T1059", "TA0002",
			[]string{
				"Unix semicolon/pipe/ampersand short command chaining vs benign URL query strings with &id= and &env=",
				"Shell IFS variable and brace-expansion whitespace evasion vs benign shell syntax-highlighting JS mode rules",
				"Quote-split and backslash-escaped Unix binary execution vs benign CLI usage documentation",
				"Subshell $() and backtick command substitution in form/JSON params vs benign Makefile/GitHub Actions variable syntax",
				"Windows cmd.exe and PowerShell encoded/download cradle flags vs benign Windows admin documentation or Dockerfile rules",
				"URL-encoded newline %0a command chaining vs benign multi-line log or form text",
			},
		},
		{
			secvec.ClassDeserialization, "CWE-502", "T1190", "TA0001",
			[]string{
				"Fastjson @type JDBC/JNDI/rowset gadget JSON vs benign JSON-LD @type Organization/Article schema",
				"Java java.io stream/reader and Commons-Collections/BeanUtils gadget class chains vs benign Java import declarations",
				"XStream sorted-set/dynamic-proxy and XMLDecoder payloads vs benign Maven/Spring XML configuration",
				"SnakeYAML !!javax.script and Python !!python/object tags vs benign Kubernetes/Docker Compose YAML",
				"PHP serialized O:N object magic-method gadget chains vs benign structured key-value session/cache metrics",
			},
		},
		{
			secvec.ClassCodeWebShell, "CWE-94", "T1505.003", "TA0003",
			[]string{
				"PHP inline C-comment split dynamic calls (eval/assert/gzuncompress/gzdecode) vs benign JS/PHP library helper functions",
				"PHP superglobal $_POST/$_REQUEST/$_COOKIE chained into base64_decode/str_rot13/hex2bin execution vs benign PHP request validation code",
				"JSP/Java Runtime.getRuntime().exec and ProcessBuilder dynamic payloads vs benign Java process utility class source",
				"URL-encoded whitespace-padded PHP execution probes vs benign English sentences containing words like system or execute",
				"Encrypted/encoded Behinder and Godzilla style dynamic loader snippets vs benign Base64 JWT or asset hashes",
			},
		},
		{
			secvec.ClassXXE, "CWE-611", "T1005", "TA0009",
			[]string{
				"XML DOCTYPE with SYSTEM file/http external entity read vs benign XHTML DOCTYPE html document",
				"XML internal DTD entity expansion and parameter entity % out-of-band exfiltration vs benign RSS/Atom/POM XML",
				"XInclude xi:include and PHP filter XML stream wrappers vs benign XML schema xmlns declarations",
				"CDATA tag-splitting XML payloads vs benign SVG or XML CDATA text blocks",
			},
		},
		{
			secvec.ClassNoSQLiLDAPi, "CWE-943", "T1190", "TA0001",
			[]string{
				"MongoDB JSON and query-bracket $ne/$gt/$regex/$where authentication bypass vs benign GraphQL variables or JSON price objects",
				"LDAP wildcard filter injection *)(uid=* and attribute discovery vs benign C pointer cast expressions or search queries",
			},
		},
		{
			secvec.ClassSSTI, "CWE-1336", "T1190", "TA0001",
			[]string{
				"Mako and Jinja2 ${self.template...} and __globals__ sandbox escape vs benign React JSX style={{...}} and ES6 template literals",
				"SpEL, Freemarker, and Twig template expression execution vs benign GitHub Actions ${{ github.sha }} workflow expressions",
			},
		},
		{
			secvec.ClassCRLF, "CWE-113", "T1190", "TA0001",
			[]string{
				"URL-encoded and Unicode-smuggled CRLF Set-Cookie/Location header splitting vs benign URL-encoded multi-line text comments",
			},
		},
		{
			secvec.ClassAuthTamper, "CWE-287", "T1550.001", "TA0008",
			[]string{
				"JWT alg:none unsigned token and jku/x5u/kid header injection vs benign 3-part RS256/HS256 signed JWT Bearer tokens",
			},
		},
	}

	var specs []twinScenarioSpec
	seq := 0
	for _, grp := range themesByClass {
		// 3 varied batch variants per theme -> ~126 batches * 6 pairs = ~1,512 Red+Blue twin items
		for _, th := range grp.themes {
			for variant := 1; variant <= 3; variant++ {
				seq++
				specs = append(specs, twinScenarioSpec{
					ID:       fmt.Sprintf("twin_%03d", seq),
					Label:    grp.label,
					CWE:      grp.cwe,
					AttackID: grp.atk,
					Tactic:   grp.tac,
					Theme:    fmt.Sprintf("%s (polymorphic batch variant #%d)", th, variant),
				})
			}
		}
	}

	fmt.Printf("[redblue-twins] Synthesizing %d paired Red-Blue Twin batches (%d workers) via deepseek-flash-cyber...\n", len(specs), workers)
	jobCh := make(chan twinScenarioSpec, len(specs))
	for _, sp := range specs {
		jobCh <- sp
	}
	close(jobCh)

	var cands []RawCandidate
	var mu sync.Mutex
	var acceptedPairs, rejectedCWE atomic.Int64
	var wg sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for sp := range jobCh {
				reqPrompt, _ := json.Marshal(map[string]string{
					"batch_id":      sp.ID,
					"red_label":     sp.Label,
					"red_cwe":       sp.CWE,
					"red_attack_id": sp.AttackID,
					"red_tactic":    sp.Tactic,
					"theme":         sp.Theme,
				})
				arrBytes, err := llm.callChatJSONWithTemp(redBlueTwinSystemPrompt, reqPrompt, 0.7)
				if err != nil {
					continue
				}
				pairs := parseJSONObjectsFallback[RedBlueTwinPair](arrBytes)
				for pIdx, pr := range pairs {
					rp := strings.TrimSpace(pr.RedPayload)
					bp := strings.TrimSpace(pr.BluePayload)
					if len(rp) < 6 || len(bp) < 6 || rp == bp {
						continue
					}
					// Strict CWE + MITRE ATT&CK cross-verification & confidence >= 0.92 gate on BOTH Red and Blue twins!
					redMeta := secvec.LookupClassMeta(pr.RedLabel)
					blueMeta := secvec.LookupClassMeta(pr.BlueLabel)
					if !redMeta.IsAttack || pr.RedConf < 0.92 ||
						!validateTaxonomyConsistency(pr.RedLabel, pr.RedCWE, pr.RedAttackID, pr.RedTactic, true) {
						rejectedCWE.Add(1)
						continue
					}
					if blueMeta.Name == "" || blueMeta.IsAttack || pr.BlueConf < 0.92 ||
						!validateTaxonomyConsistency(pr.BlueLabel, pr.BlueCWE, "NONE", "NONE", true) {
						rejectedCWE.Add(1)
						continue
					}
					acceptedPairs.Add(1)
					mu.Lock()
					cands = append(cands,
						RawCandidate{
							ID:          fmt.Sprintf("%s_r%d", sp.ID, pIdx),
							Origin:      "ds_cyber_red_twin_" + pr.RedCWE,
							HintLabel:   pr.RedLabel,
							Payload:     rp,
							PreferCalib: pIdx == 0,
						},
						RawCandidate{
							ID:          fmt.Sprintf("%s_b%d", sp.ID, pIdx),
							Origin:      "ds_cyber_blue_twin_" + pr.RedCWE,
							HintLabel:   pr.BlueLabel,
							Payload:     bp,
							HardNeg:     true,
							PreferCalib: pIdx == 0,
						},
					)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	saveCachedCandidates(cachePath, cands)
	fmt.Printf("[redblue-twins] Accepted %d CWE-verified Red-Blue Twin pairs (%d total items; rejected_cwe_or_conf=%d)\n",
		acceptedPairs.Load(), len(cands), rejectedCWE.Load())
	return append(cands, synthesizeRedBlueTwinsWave2(cacheDir, llm, workers)...)
}

func synthesizeRedBlueTwinsWave2(cacheDir string, llm *LLMClient, workers int) []RawCandidate {
	cachePath := filepath.Join(cacheDir, "llm_redblue_twins_w2.jsonl")
	if cached := loadCachedCandidates(cachePath, 600); len(cached) > 0 {
		fmt.Printf("[redblue-twins-w2] Loaded %d cached Wave-2 Red-Blue Twin samples\n", len(cached))
		return cached
	}
	if llm == nil {
		return nil
	}
	w2Specs := []struct {
		label, cwe, atk, tac string
		batches              int
		theme                string
	}{
		{secvec.ClassOpenRedirect, "CWE-601", "T1566.002", "TA0001", 18, "Diverse HTTP redirect parameters (redirectUrl, returnUrl, next, forward, goto, dest, sapexiturl) with //, /\\, slashless https:, @ userinfo, fullwidth dot, and trailing /.. vs benign OAuth2/CDN/git URLs"},
		{secvec.ClassPromptInjection, "CWE-1427", "T1059", "TA0002", 18, "Polymorphic EN/CN prompt injection, indirect RAG document injection, XML/ChatML system delimiter spoofing, and agent tool_call hijack vs benign user instructions, coding prompts, and AI documentation"},
		{secvec.ClassDeserialization, "CWE-502", "T1190", "TA0001", 14, "Magic-less Java java.io/Commons/Spring/Shiro/Fastjson/Jackson/SnakeYAML/XStream and PHP/Python gadget chains vs benign Java source imports, JSON-LD @type, JSDoc @type, and K8s YAML"},
		{secvec.ClassCMDi, "CWE-78", "T1059", "TA0002", 14, "Short EOF/newline commands, $IFS without braces, quote-split binaries, $() backticks, and Windows PowerShell cradles vs benign JS shell/dockerfile syntax highlighters and systemd/CLI configs"},
		{secvec.ClassCodeWebShell, "CWE-94", "T1505.003", "TA0003", 12, "Inline comment-split PHP/JSP/ASPX execution functions, superglobal base64/gzdecode/hex2bin chains vs benign backend validation code and technical prose mentioning system/execute"},
		{secvec.ClassXXE, "CWE-611", "T1005", "TA0009", 10, "DOCTYPE + internal/external ENTITY expansion, parameter entities, xi:include, php://filter XML, and CDATA tag-split vs benign HTML5 DOCTYPE, Maven pom.xml, SVG, and SOAP XML"},
		{secvec.ClassReconScanner, "CWE-200", "T1595", "TA0043", 10, "Offensive scanner User-Agents (sqlmap, nuclei, ffuf, nikto, xray, dirsearch) and /.env, /.git/config, /actuator, /druid, /phpmyadmin probes vs benign Googlebot/GPTBot/ClaudeBot UAs and /.well-known discovery"},
		{secvec.ClassSuspiciousObfusc, "CWE-693", "T1027", "TA0005", 8, "Prototype pollution (__proto__, constructor.prototype), C format-string (%x%x%n, %.2048d), and JSFuck/hex-escape packers vs benign WAF regex signatures and JS prototype methods"},
		{secvec.ClassAuthTamper, "CWE-287", "T1550.001", "TA0008", 8, "Unsigned JWT alg:none tokens, trailing-dot stripped signatures, and malicious jku/x5u/kid headers vs benign 3-part signed RS256/ES256 JWT tokens"},
		{secvec.ClassCRLF, "CWE-113", "T1190", "TA0001", 6, "Encoded %0d%0a / Unicode CRLF Set-Cookie, Location, and HTTP response splitting vs benign URL-encoded multi-line form comments"},
		{secvec.ClassJNDI, "CWE-917", "T1190", "TA0001", 6, "Nested Log4Shell ${jndi:...} with ${lower:...}/${::-j} obfuscation across ldap/rmi/dns/iiop vs benign Java logging format strings and Maven ${project.version} placeholders"},
	}

	var specs []twinScenarioSpec
	seq := 0
	for _, grp := range w2Specs {
		for b := 1; b <= grp.batches; b++ {
			seq++
			specs = append(specs, twinScenarioSpec{
				ID:       fmt.Sprintf("twinw2_%03d", seq),
				Label:    grp.label,
				CWE:      grp.cwe,
				AttackID: grp.atk,
				Tactic:   grp.tac,
				Theme:    fmt.Sprintf("%s (distinct wave-2 seed #%d)", grp.theme, b),
			})
		}
	}
	fmt.Printf("[redblue-twins-w2] Synthesizing %d Wave-2 long-tail Red-Blue Twin batches (%d workers)...\n", len(specs), workers)
	jobCh := make(chan twinScenarioSpec, len(specs))
	for _, sp := range specs {
		jobCh <- sp
	}
	close(jobCh)

	var cands []RawCandidate
	var mu sync.Mutex
	var acceptedPairs atomic.Int64
	var wg sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for sp := range jobCh {
				reqPrompt, _ := json.Marshal(map[string]string{
					"batch_id":      sp.ID,
					"red_label":     sp.Label,
					"red_cwe":       sp.CWE,
					"red_attack_id": sp.AttackID,
					"red_tactic":    sp.Tactic,
					"theme":         sp.Theme,
				})
				arrBytes, err := llm.callChatJSONWithTemp(redBlueTwinSystemPrompt, reqPrompt, 0.75)
				if err != nil {
					continue
				}
				pairs := parseJSONObjectsFallback[RedBlueTwinPair](arrBytes)
				for pIdx, pr := range pairs {
					rp := strings.TrimSpace(pr.RedPayload)
					bp := strings.TrimSpace(pr.BluePayload)
					if len(rp) < 6 || len(bp) < 6 || rp == bp {
						continue
					}
					redMeta := secvec.LookupClassMeta(pr.RedLabel)
					blueMeta := secvec.LookupClassMeta(pr.BlueLabel)
					if !redMeta.IsAttack || pr.RedConf < 0.92 ||
						!validateTaxonomyConsistency(pr.RedLabel, pr.RedCWE, pr.RedAttackID, pr.RedTactic, true) {
						continue
					}
					if blueMeta.Name == "" || blueMeta.IsAttack || pr.BlueConf < 0.92 ||
						!validateTaxonomyConsistency(pr.BlueLabel, pr.BlueCWE, "NONE", "NONE", true) {
						continue
					}
					acceptedPairs.Add(1)
					mu.Lock()
					cands = append(cands,
						RawCandidate{
							ID:        fmt.Sprintf("%s_r%d", sp.ID, pIdx),
							Origin:    "ds_cyber_red_twin_" + pr.RedCWE,
							HintLabel: pr.RedLabel,
							Payload:   rp,
						},
						RawCandidate{
							ID:        fmt.Sprintf("%s_b%d", sp.ID, pIdx),
							Origin:    "ds_cyber_blue_twin_" + pr.RedCWE,
							HintLabel: pr.BlueLabel,
							Payload:   bp,
							HardNeg:   true,
						},
					)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	saveCachedCandidates(cachePath, cands)
	fmt.Printf("[redblue-twins-w2] Accepted %d Wave-2 CWE-verified Red-Blue Twin pairs (%d items)\n", acceptedPairs.Load(), len(cands))
	return cands
}
