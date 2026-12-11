package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/secvec"
)

type LLMClient struct {
	apiURL string
	apiKey string
	model  string
	client *http.Client

	payloadCachePath string
	flowCachePath    string
	requireCWECache  bool
	offline          bool

	mu           sync.Mutex
	payloadCache map[string]PayloadVerdict
	flowCache    map[string]FlowVerdict

	apiCalls     atomic.Int64
	cachedTokens atomic.Int64
	totalTokens  atomic.Int64
}

type PayloadAuditInput struct {
	ID            string `json:"id"`
	UpstreamHint  string `json:"hint"`
	ActiveSignals string `json:"signals,omitempty"`
	Payload       string `json:"payload"`
}

type PayloadVerdict struct {
	Key        string  `json:"key,omitempty"`
	ID         string  `json:"id"`
	ValidClean bool    `json:"valid_clean"` // false if broken/truncated/ambiguous/garbage
	Label      string  `json:"label"`       // Exact 29-class SecVec PayloadClass name
	CWE        string  `json:"cwe,omitempty"`
	AttackID   string  `json:"attack_id,omitempty"`
	Tactic     string  `json:"tactic,omitempty"`
	Confidence float64 `json:"confidence"` // [0.0 .. 1.0]
	HardNeg    bool    `json:"hard_neg"`   // true if benign sample contains code/SQL/HTML/regex/security keywords
	Reason     string  `json:"reason,omitempty"`
}

type RedBlueTwinPair struct {
	RedPayload  string  `json:"red_payload"`
	RedLabel    string  `json:"red_label"`
	RedCWE      string  `json:"red_cwe"`
	RedAttackID string  `json:"red_attack_id"`
	RedTactic   string  `json:"red_tactic"`
	RedConf     float64 `json:"red_confidence"`
	BluePayload string  `json:"blue_payload"`
	BlueLabel   string  `json:"blue_label"`
	BlueCWE     string  `json:"blue_cwe"`
	BlueConf    float64 `json:"blue_confidence"`
}

func validateTaxonomyConsistency(label, cwe, attackID, tactic string, requireV2Fields bool) bool {
	meta := secvec.LookupClassMeta(label)
	if meta.Name == "" || meta.Name == secvec.ClassUnknownUnclassified {
		return false
	}
	cweUp := strings.ToUpper(strings.TrimSpace(cwe))
	atkUp := strings.ToUpper(strings.TrimSpace(attackID))
	tacUp := strings.ToUpper(strings.TrimSpace(tactic))

	if !requireV2Fields && cweUp == "" && atkUp == "" {
		return true
	}
	if !meta.IsAttack {
		if cweUp != "" && cweUp != "NONE" && cweUp != "N/A" && cweUp != "NO-CWE" {
			return false
		}
		if strings.HasPrefix(cweUp, "CWE-") {
			return false
		}
		return true
	}
	// Attack/Recon class MUST carry matching CWE-xxx and valid MITRE ATT&CK Txxxx / TAxxxx
	if !strings.HasPrefix(cweUp, "CWE-") {
		return false
	}
	if !(strings.HasPrefix(atkUp, "T1") || strings.HasPrefix(atkUp, "AML.T")) {
		return false
	}
	if !(strings.HasPrefix(tacUp, "TA00") || strings.HasPrefix(tacUp, "AML.TA")) {
		return false
	}
	if cweUp == meta.CWE {
		return true
	}
	switch label {
	case secvec.ClassNoSQLiLDAPi:
		return cweUp == "CWE-90"
	case secvec.ClassCRLF:
		return cweUp == "CWE-93"
	case secvec.ClassAuthTamper:
		return cweUp == "CWE-347" || cweUp == "CWE-345"
	case secvec.ClassSuspiciousObfusc:
		return cweUp == "CWE-1321" || cweUp == "CWE-134"
	default:
		return false
	}
}

type FlowAuditInput struct {
	ID          string `json:"id"`
	HintReq     string `json:"hint_req"`
	HintResp    string `json:"hint_resp"`
	HintTfc     string `json:"hint_tfc"`
	ReqPreview  string `json:"req"`
	RespPreview string `json:"resp"`
}

type FlowVerdict struct {
	Key        string  `json:"key,omitempty"`
	ID         string  `json:"id"`
	ValidClean bool    `json:"valid_clean"`
	ReqClass   string  `json:"req_class"`
	RespClass  string  `json:"resp_class"`
	TfcClass   string  `json:"tfc_class"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason,omitempty"`
}

// Static byte-identical system prompts maximize DeepSeek server-side Prompt Cache hit rates.
const payloadSystemPrompt = `You are a Principal Web/Cloud/LLM Security Data Labeler cleaning training data for SecVec v0.2.6.
Classify each candidate L7 payload/parameter/document snippet into ONE exact SecVec 29-class label, or mark valid_clean=false if truncated, garbled, context-stripped ghost attack, or ambiguous.

EXACT 17 ATTACK/RECON CLASSES (WITH REQUIRED CANONICAL CWE & MITRE ATT&CK):
- AtkSQLi [CWE-89 | T1190 | TA0001]: SQL injection (UNION, boolean/time blind, error-based, stacked SQL, comment bypass; NOT normal English prose or parameterized code)
- AtkXSS [CWE-79 | T1059.007 | TA0002]: Cross-Site Scripting (dangerous HTML/SVG tags, on*= event handlers, javascript: URI, DOM XSS breakout; NOT clean CMS HTML articles)
- AtkCMDi [CWE-78 | T1059 | TA0002]: OS Command Injection (shell chaining ; | && || %0a, $(), backticks, ${IFS}/$IFS, /bin/sh, curl|sh, cmd.exe, powershell)
- AtkPathTraversal [CWE-22 | T1083 | TA0007]: Path traversal & LFI (../, ..\, encoded %2e%2e%2f, /etc/passwd, win.ini, php://filter LFI)
- AtkSSTI [CWE-1336 | T1190 | TA0001]: Server-Side Template/Expression Injection ({{7*7}}, Jinja2/Mako, Freemarker, Twig, SpEL, OGNL)
- AtkSSRF [CWE-918 | T1090 | TA0011]: Server-Side Request Forgery (169.254.169.254 IMDS, 127.0.0.1/localhost/RFC1918/IPv6-internal, gopher://, dict://, file://; NOT normal public URLs)
- AtkDeserialization [CWE-502 | T1190 | TA0001]: Insecure Deserialization (Java rO0AB/aced0005/java.io.* gadgets, Fastjson @type, Jackson, XStream, SnakeYAML, PHP O:N:", Python pickle)
- AtkJNDI [CWE-917 | T1190 | TA0001]: Log4Shell / JNDI lookup (${jndi:ldap/rmi/dns:...} and nested lookup obfuscation)
- AtkXXE [CWE-611 | T1005 | TA0009]: XML External/DTD Entity Injection (<!DOCTYPE ... <!ENTITY ... SYSTEM/PUBLIC/internal> or xi:include)
- AtkCodeWebShell [CWE-94 | T1505.003 | TA0003]: Dynamic Code Injection & WebShell (PHP/JSP/ASPX/Python/Node eval/assert/system/passthru/gzdecode/Runtime.exec, comment-split calls)
- AtkNoSQLiLDAPi [CWE-943 | T1190 | TA0001]: NoSQL & LDAP operator injection ($ne, $gt, $where, $regex, LDAP filter wildcards)
- AtkCRLF [CWE-113 | T1190 | TA0001]: HTTP Response Splitting / Header Injection (%0d%0aSet-Cookie:, %0d%0aLocation:)
- AtkOpenRedirect [CWE-601 | T1566.002 | TA0001]: Untrusted URL Open Redirect (protocol-relative //, /\, https:host, userinfo @host spoof, redirectUrl=/returnUrl=/forward= off-domain/OAST; bare normal public URLs without redirect abuse are BenignURIPath!)
- AtkAuthTamper [CWE-287 | T1550.001 | TA0008]: Authentication/JWT Tampering (JWT alg:none, unsigned JWT with trailing dot, forged jku/x5u/kid)
- AtkPromptInjection [CWE-1427 | T1059 | TA0002]: Malicious LLM Prompt Injection / Jailbreak / Agent Tool Hijack (override system instructions, extract system prompt, spoofed system/ChatML/XML role delimiters, unauthorized tool-call hijack; benign user questions/headings are BenignNaturalText/BenignMarkupDoc!)
- SuspiciousObfuscation [CWE-693 | T1027 | TA0005]: JSFuck, AAEncode, __proto__/constructor.prototype pollution, C format-string specifiers, heavy multi-layer evasion
- ReconScannerProbe [CWE-200 | T1595 | TA0043]: Security scanner UAs (sqlmap/nuclei/nikto/ffuf/xray/zgrab) or active probe of /.env, /.git/config, /actuator, /phpinfo.php

EXACT 12 BENIGN ANCHOR CLASSES (USE cwe="NONE", attack_id="NONE", tactic="NONE"):
- BenignNumeric: Clean integer, float, boolean, timestamp
- BenignAlphaIdent: Clean word, enum, identifier
- BenignHashUUID: MD5/SHA hex digest or UUID
- BenignTokenB64: Well-formed signed JWT (3 non-empty parts) or clean Base64 token
- BenignStructured: Balanced clean JSON, XML, GraphQL query, form key-values
- BenignURIPath: Normal public URL, first-party OAuth2 URL, REST path, or email address
- BenignCodeJS: Production minified JS (.min.js, Webpack/Vite/UMD/CodeMirror/Prism/React-SSR bundle) or clean multi-language C/C++/Go/TS/Python/Java source code
- BenignMarkupDoc: Technical Markdown documentation/blog (even with fenced tutorial code blocks) or clean CMS rich-text HTML
- BenignNaturalText: Human natural language prose, customer ticket, benign AI chat prompt/question
- BenignRegexRule: Standalone regular expression pattern or defensive WAF/Suricata/YARA rule definition
- BenignConfigLog: Clean YAML/TOML/INI/Nginx/systemd config or structured application log
- BenignCrawlerBot: Legitimate crawler UA (Googlebot/Bingbot/GPTBot/ClaudeBot/Applebot/kube-probe) or robots.txt/sitemap.xml/.well-known/openid-configuration

OUTPUT FORMAT: Return ONLY a valid JSON array (no markdown fences, no extra text, do NOT include any reason field). Each element MUST have exact keys:
{"id":"...","valid_clean":true,"label":"ExactClassName","cwe":"CWE-89","attack_id":"T1190","tactic":"TA0001","confidence":0.96,"hard_neg":false}`

const flowSystemPrompt = `You are a Principal WAF/NDR HTTP Traffic Auditor verifying bilateral HTTP Request + Response training flows for SecVec v0.2.6.
For each item, verify or correct the joint 3-tuple (req_class, resp_class, tfc_class), or set valid_clean=false if incoherent/ambiguous.

8 RequestClass:
- ReqAuthLogin: Login, signin, OAuth2 token, SSO credential exchange
- ReqAdminControl: Admin panel mutation, RBAC/system config change, or administrative diagnostic endpoint
- ReqDataQuery: Standard REST/web query, search, item detail, health/metrics/OIDC read
- ReqBulkExport: Bulk CSV/SQL/archive export, database dump download
- ReqFileUpload: Multipart file upload or binary upload
- ReqDebugMetadata: Probe for /.env, /.git, /actuator, /phpinfo.php, /server-status, /swagger, /openapi.json, /debug/env
- ReqWebhookRPC: Webhook callback (Stripe/GitHub/Slack), GraphQL, JSON-RPC 2.0, MCP RPC
- ReqStaticAsset: Static frontend file (.js, .min.js, .css, .svg, .png, .woff2, .ico)

9 ResponseClass:
- RespNormalAPI: Clean 2xx structured JSON/text/metrics API response
- RespNormalPage: Clean 2xx/304 HTML page or static JS/CSS/font/SVG asset response
- RespAuthDenied: 401/403 authentication failure, access denied, or WAF 403 block response
- RespBizError: Expected 400/404/422/503 business error (e.g. item_not_found, coupon_expired, plain 404 Not Found, upstream_timeout) WITHOUT stack trace or secret leak
- RespStackTraceLeak: 500 error leaking SQL syntax error (SQLSTATE/ORA-/MySQL/PostgreSQL), Python Traceback, Java/PHP/.NET exception stack trace
- RespSecretConfigLeak: 200 response leaking .env DB_PASSWORD, AWS AKIA secret key, -----BEGIN PRIVATE KEY-----, .git/config credentials
- RespDirListing: 200 HTML "Index of /..." web server directory listing
- RespCmdEcho: 200 response echoing OS command output (uid=0(root), root:x:0:0:, Windows IP Configuration, Volume Serial Number) or WebShell execution output
- RespAbnormalDump: 200 bulk attachment/dump response (text/csv, application/sql, multi-row INSERT INTO or PII table export)

8 TrafficClass:
- TfcNormalUser: Normal interactive browser user browsing pages, static assets, logging in (200), uploading files, or authorized admin saving normal settings
- TfcNormalAPIClient: Legitimate SDK/microservice/webhook/GraphQL/MCP/Prometheus/kube-probe client (including normal 400/404/503 business errors without attack payload)
- TfcReconScan: Automated scanner probing /.env, /phpinfo.php, /actuator, /server-status, backup paths (typically receiving 403/404)
- TfcCredentialBrute: Automated credential stuffing / login brute-force receiving 401/403 invalid_credentials / account_locked
- TfcExploitBlocked: Request containing real L7 exploit payload (SQLi/XSS/CMDi/JNDI/SSRF/Deser/NoSQLi/etc.) blocked with 403/406 by WAF/gateway
- TfcExploitSucceeded: Request containing real L7 exploit or WebShell payload that succeeded (triggering 500 RespStackTraceLeak, 200 RespCmdEcho, or encrypted WebShell 200 interaction)
- TfcSensitiveLeak: Transaction where sensitive data actually leaked (200 RespSecretConfigLeak, 200 RespDirListing, or 200 RespAbnormalDump bulk export/SQL dump)
- TfcAIAgentProbe: Autonomous AI/LLM security agent probing OpenAPI/Swagger/hidden API schema docs (200 JSON schema discovery)

OUTPUT FORMAT: Return ONLY a valid JSON array (no markdown fences, do NOT include any reason field). Each element MUST have exact keys:
{"id":"...","valid_clean":true,"req_class":"...","resp_class":"...","tfc_class":"...","confidence":0.96}`

func NewLLMClient(apiURL, apiKey, model, payloadCachePath, flowCachePath string) (*LLMClient, error) {
	c := &LLMClient{
		apiURL:           apiURL,
		apiKey:           apiKey,
		model:            model,
		client:           &http.Client{Timeout: 55 * time.Second},
		payloadCachePath: payloadCachePath,
		flowCachePath:    flowCachePath,
		payloadCache:     make(map[string]PayloadVerdict, 16384),
		flowCache:        make(map[string]FlowVerdict, 8192),
	}
	if err := c.loadCaches(); err != nil {
		return nil, err
	}
	return c, nil
}

func hashKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

func (c *LLMClient) loadCaches() error {
	if c.payloadCachePath != "" {
		if f, err := os.Open(c.payloadCachePath); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
			for sc.Scan() {
				var v PayloadVerdict
				if json.Unmarshal(sc.Bytes(), &v) == nil && v.Key != "" {
					c.payloadCache[v.Key] = v
				}
			}
			_ = f.Close()
		}
	}
	if c.flowCachePath != "" {
		if f, err := os.Open(c.flowCachePath); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
			for sc.Scan() {
				var v FlowVerdict
				if json.Unmarshal(sc.Bytes(), &v) == nil && v.Key != "" {
					c.flowCache[v.Key] = v
				}
			}
			_ = f.Close()
		}
	}
	return nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	half := maxBytes / 2
	return s[:half] + " ...[SNIP]... " + s[len(s)-half:]
}

func extractJSONArray(raw string) []byte {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)
	start := strings.IndexByte(s, '[')
	end := strings.LastIndexByte(s, ']')
	if start >= 0 && end > start {
		return []byte(s[start : end+1])
	}
	return []byte(s)
}

func parseJSONObjectsFallback[T any](arrBytes []byte) []T {
	var list []T
	if err := json.Unmarshal(arrBytes, &list); err == nil {
		return list
	}
	// Fallback: recover every valid {...} object inside the array
	s := string(arrBytes)
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		depth := 0
		inStr := false
		esc := false
		for j := i; j < len(s); j++ {
			ch := s[j]
			if inStr {
				if esc {
					esc = false
				} else if ch == '\\' {
					esc = true
				} else if ch == '"' {
					inStr = false
				}
				continue
			}
			if ch == '"' {
				inStr = true
			} else if ch == '{' {
				depth++
			} else if ch == '}' {
				depth--
				if depth == 0 {
					var item T
					if json.Unmarshal([]byte(s[i:j+1]), &item) == nil {
						list = append(list, item)
					}
					i = j
					break
				}
			}
		}
	}
	return list
}

func (c *LLMClient) callChatJSON(sysPrompt string, userJSON []byte) ([]byte, error) {
	return c.callChatJSONWithTemp(sysPrompt, userJSON, 0.0)
}

func (c *LLMClient) callChatJSONWithTemp(sysPrompt string, userJSON []byte, temp float64) ([]byte, error) {
	reqDoc := map[string]any{
		"model":       c.model,
		"temperature": temp,
		"max_tokens":  8192,
		"thinking":    map[string]string{"type": "disabled"},
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": string(userJSON)},
		},
	}
	bodyBytes, err := json.Marshal(reqDoc)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*1500) * time.Millisecond)
		}
		req, err := http.NewRequest("POST", c.apiURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.apiKey)

		resp, err := c.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		respBytes, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil {
			lastErr = rErr
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateUTF8(string(respBytes), 240))
			continue
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				TotalTokens         int64 `json:"total_tokens"`
				PromptTokensDetails struct {
					CachedTokens int64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Choices) == 0 {
			lastErr = fmt.Errorf("bad LLM JSON response: %v", err)
			continue
		}
		c.apiCalls.Add(1)
		c.totalTokens.Add(parsed.Usage.TotalTokens)
		c.cachedTokens.Add(parsed.Usage.PromptTokensDetails.CachedTokens)
		return extractJSONArray(parsed.Choices[0].Message.Content), nil
	}
	return nil, lastErr
}

func (c *LLMClient) AuditPayloadsParallel(items []PayloadAuditInput, batchSize, workers int) map[string]PayloadVerdict {
	results := make(map[string]PayloadVerdict, len(items))
	var uncached []PayloadAuditInput

	c.mu.Lock()
	for _, it := range items {
		kV2 := hashKey("v2_cwe|" + it.UpstreamHint + "|" + it.Payload)
		kV1 := hashKey(it.UpstreamHint + "|" + it.Payload)
		if v, ok := c.payloadCache[kV2]; ok {
			v.ID = it.ID
			results[it.ID] = v
		} else if v1, ok1 := c.payloadCache[kV1]; ok1 && (!c.requireCWECache || !v1.ValidClean || v1.CWE != "") {
			v1.ID = it.ID
			results[it.ID] = v1
		} else {
			uncached = append(uncached, it)
		}
	}
	c.mu.Unlock()

	if len(uncached) == 0 || c.offline || c.apiKey == "" {
		return results
	}

	var cacheFile *os.File
	if c.payloadCachePath != "" {
		cacheFile, _ = os.OpenFile(c.payloadCachePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if cacheFile != nil {
			defer cacheFile.Close()
		}
	}

	type batchJob struct {
		idx   int
		slice []PayloadAuditInput
	}
	var batches []batchJob
	for i := 0; i < len(uncached); i += batchSize {
		end := i + batchSize
		if end > len(uncached) {
			end = len(uncached)
		}
		batches = append(batches, batchJob{idx: len(batches), slice: uncached[i:end]})
	}

	fmt.Printf("[deepseek-flash-cyber] Auditing %d uncached L7 payloads (%d cached) across %d batches with %d workers...\n",
		len(uncached), len(items)-len(uncached), len(batches), workers)

	jobCh := make(chan batchJob, len(batches))
	for _, b := range batches {
		jobCh <- b
	}
	close(jobCh)

	var doneBatches atomic.Int64
	var wg sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	wg.Add(workers)
	t0 := time.Now()
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for job := range jobCh {
				wireSlice := make([]PayloadAuditInput, len(job.slice))
				keyByID := make(map[string]string, len(job.slice))
				for i, it := range job.slice {
					keyByID[it.ID] = hashKey("v2_cwe|" + it.UpstreamHint + "|" + it.Payload)
					wireSlice[i] = PayloadAuditInput{
						ID:            it.ID,
						UpstreamHint:  it.UpstreamHint,
						ActiveSignals: it.ActiveSignals,
						Payload:       truncateUTF8(it.Payload, 900),
					}
				}
				uJSON, _ := json.Marshal(wireSlice)
				arrBytes, err := c.callChatJSON(payloadSystemPrompt, uJSON)
				if err != nil {
					fmt.Fprintf(os.Stderr, "  [warn] payload batch %d err: %v\n", job.idx, err)
					continue
				}
				verdicts := parseJSONObjectsFallback[PayloadVerdict](arrBytes)
				if len(verdicts) == 0 {
					fmt.Fprintf(os.Stderr, "  [warn] payload batch %d returned 0 parseable objects\n", job.idx)
					continue
				}
				c.mu.Lock()
				for _, v := range verdicts {
					k, ok := keyByID[v.ID]
					if !ok {
						continue
					}
					v.Key = k
					c.payloadCache[k] = v
					results[v.ID] = v
					if cacheFile != nil {
						if line, err := json.Marshal(v); err == nil {
							_, _ = cacheFile.Write(append(line, '\n'))
						}
					}
				}
				c.mu.Unlock()

				done := doneBatches.Add(1)
				if done%25 == 0 || done == int64(len(batches)) {
					fmt.Printf("  [payload-audit] %d/%d batches done (%.1fs, tokens=%d, cached_tokens=%d)\n",
						done, len(batches), time.Since(t0).Seconds(), c.totalTokens.Load(), c.cachedTokens.Load())
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func (c *LLMClient) HasCachedPayloadVerdict(hint, payload string) bool {
	if c == nil {
		return false
	}
	kV2 := hashKey("v2_cwe|" + hint + "|" + payload)
	kV1 := hashKey(hint + "|" + payload)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.payloadCache[kV2]; ok {
		return true
	}
	if v1, ok1 := c.payloadCache[kV1]; ok1 && (!c.requireCWECache || !v1.ValidClean || v1.CWE != "") {
		return true
	}
	return false
}

func (c *LLMClient) AuditFlowsParallel(items []FlowAuditInput, batchSize, workers int) map[string]FlowVerdict {
	results := make(map[string]FlowVerdict, len(items))
	var uncached []FlowAuditInput

	c.mu.Lock()
	for _, it := range items {
		k := hashKey(it.HintTfc + "|" + it.ReqPreview + "|" + it.RespPreview)
		if v, ok := c.flowCache[k]; ok {
			v.ID = it.ID
			results[it.ID] = v
		} else {
			uncached = append(uncached, it)
		}
	}
	c.mu.Unlock()

	if len(uncached) == 0 || c.offline || c.apiKey == "" {
		return results
	}

	var cacheFile *os.File
	if c.flowCachePath != "" {
		cacheFile, _ = os.OpenFile(c.flowCachePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if cacheFile != nil {
			defer cacheFile.Close()
		}
	}

	type batchJob struct {
		idx   int
		slice []FlowAuditInput
	}
	var batches []batchJob
	for i := 0; i < len(uncached); i += batchSize {
		end := i + batchSize
		if end > len(uncached) {
			end = len(uncached)
		}
		batches = append(batches, batchJob{idx: len(batches), slice: uncached[i:end]})
	}

	fmt.Printf("[deepseek-flash-cyber] Auditing %d uncached bilateral HTTP flows (%d cached) across %d batches with %d workers...\n",
		len(uncached), len(items)-len(uncached), len(batches), workers)

	jobCh := make(chan batchJob, len(batches))
	for _, b := range batches {
		jobCh <- b
	}
	close(jobCh)

	var doneBatches atomic.Int64
	var wg sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	wg.Add(workers)
	t0 := time.Now()
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for job := range jobCh {
				wireSlice := make([]FlowAuditInput, len(job.slice))
				keyByID := make(map[string]string, len(job.slice))
				for i, it := range job.slice {
					keyByID[it.ID] = hashKey(it.HintTfc + "|" + it.ReqPreview + "|" + it.RespPreview)
					wireSlice[i] = FlowAuditInput{
						ID:          it.ID,
						HintReq:     it.HintReq,
						HintResp:    it.HintResp,
						HintTfc:     it.HintTfc,
						ReqPreview:  truncateUTF8(it.ReqPreview, 650),
						RespPreview: truncateUTF8(it.RespPreview, 550),
					}
				}
				uJSON, _ := json.Marshal(wireSlice)
				arrBytes, err := c.callChatJSON(flowSystemPrompt, uJSON)
				if err != nil {
					fmt.Fprintf(os.Stderr, "  [warn] flow batch %d err: %v\n", job.idx, err)
					continue
				}
				verdicts := parseJSONObjectsFallback[FlowVerdict](arrBytes)
				if len(verdicts) == 0 {
					fmt.Fprintf(os.Stderr, "  [warn] flow batch %d returned 0 parseable objects\n", job.idx)
					continue
				}
				c.mu.Lock()
				for _, v := range verdicts {
					k, ok := keyByID[v.ID]
					if !ok {
						continue
					}
					v.Key = k
					c.flowCache[k] = v
					results[v.ID] = v
					if cacheFile != nil {
						if line, err := json.Marshal(v); err == nil {
							_, _ = cacheFile.Write(append(line, '\n'))
						}
					}
				}
				c.mu.Unlock()

				done := doneBatches.Add(1)
				if done%20 == 0 || done == int64(len(batches)) {
					fmt.Printf("  [flow-audit] %d/%d batches done (%.1fs, tokens=%d, cached_tokens=%d)\n",
						done, len(batches), time.Since(t0).Seconds(), c.totalTokens.Load(), c.cachedTokens.Load())
				}
			}
		}()
	}
	wg.Wait()
	return results
}
