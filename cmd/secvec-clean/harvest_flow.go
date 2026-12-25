package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yaklang/secvec"
)

type HTTPFlowRecord struct {
	ID         string  `json:"id"`
	RouteGroup string  `json:"route_group"`
	Split      string  `json:"split"` // "train" (80% route groups) or "holdout" (20% route groups)
	RawReq     string  `json:"raw_req"`
	RawResp    string  `json:"raw_resp"`
	LatencyMs  float64 `json:"latency_ms"`
	ReqClass   string  `json:"req_class"`
	RespClass  string  `json:"resp_class"`
	TfcClass   string  `json:"tfc_class"`
	IsHardNeg  bool    `json:"is_hard_negative,omitempty"`
	Audited    bool    `json:"audited"`
}

type PlanBStats struct {
	RawCandidates         int            `json:"raw_candidates"`
	DroppedQuarantine     int            `json:"dropped_quarantine"`
	DroppedCosineDedup    int            `json:"dropped_cosine_dedup"`
	SentToDeepSeek        int            `json:"sent_to_deepseek"`
	DeepSeekAccepted      int            `json:"deepseek_accepted"`
	DeepSeekRelabeled     int            `json:"deepseek_relabeled"`
	DeepSeekRejectedDirty int            `json:"deepseek_rejected_dirty"`
	FinalTrainFlows       int            `json:"final_train_flows"`
	FinalHoldoutFlows     int            `json:"final_holdout_flows"`
	ReqClassDist          map[string]int `json:"req_class_dist"`
	RespClassDist         map[string]int `json:"resp_class_dist"`
	TfcClassDist          map[string]int `json:"tfc_class_dist"`
}

func loadVerifiedAttackPayloadsByFamily(repoRoot, cacheDir string) map[string][]string {
	byFam := make(map[string][]string, 16)
	paths := []string{
		filepath.Join(cacheDir, "payload_extra_clean.jsonl"),
		filepath.Join(repoRoot, "examples", "datasets", "external_ood_train.jsonl"),
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			var r datasetRow
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			if r.Split != "" && r.Split != "train" {
				continue
			}
			if !secvec.LookupClassMeta(r.Label).IsAttack {
				continue
			}
			s := strings.TrimSpace(r.Payload)
			if len(s) >= 8 && len(s) <= 280 && len(byFam[r.Label]) < 400 {
				byFam[r.Label] = append(byFam[r.Label], s)
			}
		}
		_ = f.Close()
	}
	return byFam
}

type flowBlueprint struct {
	archetype string
	routes    []string
	hosts     []string
	reqClass  string
	respClass string
	tfcClass  string
	hardNeg   bool
	baseLat   float64
	build     func(route, host string, variant int, atkPool map[string][]string) (req, resp string)
}

func loadCustomInputFlows(inputJSONL string) []HTTPFlowRecord {
	paths := splitCSVPaths(inputJSONL)
	if len(paths) == 0 {
		return nil
	}
	var out []HTTPFlowRecord
	seq := 0
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			var r customRawRecord
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			req := r.RawReq
			if req == "" {
				req = r.RawRequest
			}
			resp := r.RawResp
			if resp == "" {
				resp = r.RawResponse
			}
			if strings.TrimSpace(req) == "" || strings.TrimSpace(resp) == "" {
				continue
			}
			seq++
			id := strings.TrimSpace(r.ID)
			if id == "" {
				id = fmt.Sprintf("flow_custom_%06d", seq)
			}
			rg := strings.TrimSpace(r.RouteGroup)
			if rg == "" {
				rg = fmt.Sprintf("rg_custom_%04d", seq/12)
			}
			sp := strings.TrimSpace(r.Split)
			if sp != "train" && sp != "holdout" {
				if (seq/12)%5 == 4 {
					sp = "holdout"
				} else {
					sp = "train"
				}
			}
			lat := r.LatencyMs
			if lat <= 0 {
				lat = 20
			}
			hReq := r.ReqClass
			if hReq == "" {
				hReq = secvec.ReqDataQuery
			}
			hResp := r.RespClass
			if hResp == "" {
				hResp = secvec.RespNormalAPI
			}
			hTfc := r.TfcClass
			if hTfc == "" {
				hTfc = secvec.TfcNormalAPIClient
			}
			out = append(out, HTTPFlowRecord{
				ID:         id,
				RouteGroup: rg,
				Split:      sp,
				RawReq:     req,
				RawResp:    resp,
				LatencyMs:  lat,
				ReqClass:   hReq,
				RespClass:  hResp,
				TfcClass:   hTfc,
				IsHardNeg:  r.IsHardNegative || r.HardNeg,
			})
		}
		_ = f.Close()
	}
	if len(out) > 0 {
		fmt.Printf("[custom-flow] Loaded %d external bilateral HTTP flows from %d file(s)\n", len(out), len(paths))
	}
	return out
}

func ExecutePlanB(repoRoot, cacheDir string, q *QuarantineIndex, llm *LLMClient, rawHFRows []cachedHFRow, maxLLMFlows, batchSize, workers int, opts CleanOptions) (*PlanBStats, error) {
	stats := &PlanBStats{
		ReqClassDist:  make(map[string]int),
		RespClassDist: make(map[string]int),
		TfcClassDist:  make(map[string]int),
	}

	atkPool := loadVerifiedAttackPayloadsByFamily(repoRoot, cacheDir)
	pickAtk := func(fam string, idx int) string {
		list := atkPool[fam]
		if len(list) > 0 {
			return list[idx%len(list)]
		}
		for _, fallback := range atkPool {
			if len(fallback) > 0 {
				return fallback[idx%len(fallback)]
			}
		}
		return "id_probe_token"
	}

	browserUAs := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
	}
	apiUAs := []string{
		"Go-http-client/2.0",
		"okhttp/4.12.0",
		"axios/1.7.4",
		"EnterpriseSDK-Java/3.8.1",
		"grpc-gateway-client/2.20.0",
	}
	scannerUAs := []string{
		"nuclei - open-source project (github.com/projectdiscovery/nuclei)",
		"Mozilla/5.0 (compatible; Nikto/2.5.0)",
		"ffuf/v2.1.0",
		"sqlmap/1.8.8#stable",
		"xray/1.9.11",
	}
	bruteUAs := []string{
		"python-requests/2.32.3",
		"python-httpx/0.27.2",
		"curl/8.8.0",
		"aiohttp/3.10.5",
	}
	agentUAs := []string{
		"python-httpx/0.27.0 claude-agent/1.2",
		"openai-agents-python/0.4.1",
		"langchain-requests/0.3.2 autonomous-auditor",
		"mcp-inspector-agent/1.0",
	}

	blueprints := []flowBlueprint{
		// 1. Browser HTML browsing (ReqDataQuery, RespNormalPage, TfcNormalUser)
		{
			archetype: "browser_html",
			routes:    []string{"/catalog/products", "/workspace/projects", "/docs/getting-started", "/community/threads", "/store/collections", "/portal/overview", "/help/articles", "/news/releases", "/courses/syllabus", "/events/schedule"},
			hosts:     []string{"www.acme-cloud.io", "portal.CONTOSO.org", "docs.devstack.dev", "shop.nordicgear.eu"},
			reqClass:  secvec.ReqDataQuery,
			respClass: secvec.RespNormalPage,
			tfcClass:  secvec.TfcNormalUser,
			baseLat:   24,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := browserUAs[v%len(browserUAs)]
				req := fmt.Sprintf("GET %s?page=%d&lang=en-US&tab=active_%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: text/html,application/xhtml+xml\r\nAccept-Language: en-US,en;q=0.9,zh-CN;q=0.8\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nCookie: sid=sess_%x; pref_theme=light\r\n\r\n",
					route, 1+(v%25), v%7, host, ua, 0x91a00+v*37)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: private, max-age=60\r\n\r\n<!DOCTYPE html><html lang=\"en\"><head><title>%s - Page %d</title></head><body><main class=\"container\"><h1>Section %d</h1><p>Updated %d items in %s.</p></main></body></html>",
					host, 1+(v%25), v, 12+(v%40), route)
				return req, resp
			},
		},
		// 2. Static Frontend Assets (ReqStaticAsset, RespNormalPage, TfcNormalUser)
		{
			archetype: "static_assets",
			routes:    []string{"/assets/vendor.%x.min.js", "/static/chunks/app-%x.js", "/dist/css/tailwind.%x.css", "/fonts/inter-var-%x.woff2", "/media/illustrations/hero_%x.svg", "/build/runtime.%x.min.js", "/public/icons/sprite_%x.svg", "/static/theme/dark_%x.css", "/_next/static/chunks/main-%x.js", "/assets/monaco-worker.%x.min.js"},
			hosts:     []string{"cdn.acme-cloud.io", "static.devstack.dev", "assets.nordicgear.eu"},
			reqClass:  secvec.ReqStaticAsset,
			respClass: secvec.RespNormalPage,
			tfcClass:  secvec.TfcNormalUser,
			hardNeg:   true,
			baseLat:   6,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := browserUAs[v%len(browserUAs)]
				path := fmt.Sprintf(route, 0x10a0+v*19)
				ctype := "application/javascript; charset=utf-8"
				body := fmt.Sprintf("!function(e,t){\"use strict\";const r={chunk:%d,ready:!0,select:function(n){return n}};e.bundle_%d=r}(globalThis);", v, v%97)
				if strings.HasSuffix(path, ".css") {
					ctype = "text/css; charset=utf-8"
					body = fmt.Sprintf(":root{--gap-%d:%dpx}.grid-shell{display:grid;color:#111827;padding:%dpx}", v%12, 8+(v%16), 4+(v%20))
				} else if strings.HasSuffix(path, ".svg") {
					ctype = "image/svg+xml"
					body = fmt.Sprintf("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\"><circle cx=\"12\" cy=\"12\" r=\"%d\"/></svg>", 24+(v%16), 24+(v%16), 5+(v%7))
				} else if strings.HasSuffix(path, ".woff2") {
					ctype = "font/woff2"
					body = fmt.Sprintf("wOF2_FONT_STREAM_CHUNK_%06d", v)
				}
				req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nSec-Fetch-Mode: no-cors\r\n\r\n", path, host, ua)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nCache-Control: public, max-age=31536000, immutable\r\n\r\n%s", ctype, body)
				return req, resp
			},
		},
		// 3. Normal Authenticated REST, OIDC /.well-known & Observability APIs (ReqDataQuery, RespNormalAPI, TfcNormalAPIClient)
		{
			archetype: "api_data_query",
			routes:    []string{"/api/v1/invoices", "/api/v2/shipments/search", "/v1/tenants/usage", "/metrics", "/readyz", "/.well-known/openid-configuration", "/.well-known/jwks.json", "/.well-known/oauth-authorization-server", "/api/v1/tickets/comments", "/.well-known/assetlinks.json"},
			hosts:     []string{"api.acme-cloud.io", "telemetry.internal.svc", "auth.devstack.dev"},
			reqClass:  secvec.ReqDataQuery,
			respClass: secvec.RespNormalAPI,
			tfcClass:  secvec.TfcNormalAPIClient,
			hardNeg:   true,
			baseLat:   14,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				if route == "/metrics" {
					req := fmt.Sprintf("GET /metrics?shard=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: Prometheus/2.54.0\r\nAccept: text/plain\r\n\r\n", v%32, host)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\r\n# HELP http_req_duration_ms Latency\n# TYPE http_req_duration_ms gauge\nhttp_req_duration_ms{shard=\"%d\"} %d.%d\n", v%32, 8+(v%20), v%9)
					return req, resp
				}
				if route == "/readyz" {
					req := fmt.Sprintf("GET /readyz?seq=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: kube-probe/1.31\r\n\r\n", v, host)
					resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ready\",\"db\":\"ok\"}"
					return req, resp
				}
				if strings.HasPrefix(route, "/.well-known/") {
					req := fmt.Sprintf("GET %s?v=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: application/json\r\n\r\n", route, v, host, apiUAs[v%len(apiUAs)])
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"issuer\":\"https://%s\",\"jwks_uri\":\"https://%s/.well-known/jwks.json\",\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k_%d\",\"use\":\"sig\"}]}", host, host, v%16)
					return req, resp
				}
				ua := apiUAs[v%len(apiUAs)]
				if v%3 == 0 {
					req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmNf%dIn0.sig%x\r\nContent-Type: application/json\r\n\r\n{\"page\":%d,\"limit\":%d,\"note\":\"Please select active orders from region_%d and update status summary.\"}",
						route, host, ua, v%50, 0x4400+v, 1+(v%15), 20+(v%30), v%8)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"code\":0,\"total\":%d,\"items\":[{\"id\":\"rec_%d\",\"state\":\"active\"}]}", 40+(v%200), 1000+v)
					return req, resp
				}
				req := fmt.Sprintf("GET %s?limit=%d&offset=%d&region=zone_%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOiJ1_%dIn0.sig%x\r\nAccept: application/json\r\n\r\n",
					route, 10+(v%40), (v%20)*10, v%6, host, ua, v, 0x8800+v)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"count\":%d,\"cursor\":\"cur_%x\"}", 1+(v%25), 0xabc0+v)
				return req, resp
			},
		},
		// 4. Hard-Negative Business 400/404/422/503 API Errors WITHOUT attack (ReqDataQuery, RespBizError, TfcNormalAPIClient)
		{
			archetype: "api_biz_error",
			routes:    []string{"/api/v1/coupons/redeem", "/api/v2/orders/lookup", "/v1/inventory/reserve", "/api/v1/subscriptions/upgrade", "/api/v2/profiles/by-handle", "/v1/payments/intent", "/api/v1/shipments/track", "/api/v2/quotas/check", "/api/v1/invites/accept", "/api/v3/ledger/entry"},
			hosts:     []string{"api.acme-cloud.io", "checkout.nordicgear.eu", "gateway.devstack.dev"},
			reqClass:  secvec.ReqDataQuery,
			respClass: secvec.RespBizError,
			tfcClass:  secvec.TfcNormalAPIClient,
			hardNeg:   true,
			baseLat:   13,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				if strings.HasPrefix(route, "/.well-known/") {
					req := fmt.Sprintf("GET %s?v=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: application/json\r\n\r\n", route, v, host, apiUAs[v%len(apiUAs)])
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"issuer\":\"https://%s\",\"jwks_uri\":\"https://%s/.well-known/jwks.json\",\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k_%d\",\"use\":\"sig\"}]}", host, host, v%16)
					return req, resp
				}
				ua := apiUAs[v%len(apiUAs)]
				codes := []struct {
					st  string
					err string
				}{
					{"404 Not Found", "resource_not_found"},
					{"400 Bad Request", "validation_failed_expired_code"},
					{"422 Unprocessable Entity", "insufficient_inventory_balance"},
					{"404 Not Found", "record_archived_or_missing"},
				}
				c := codes[v%len(codes)]
				req := fmt.Sprintf("GET %s?ref=ORD-%06d&tenant=org_%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjbGllbnRf%dIn0.sig\r\n\r\n",
					route, 10000+v*3, v%40, host, ua, v%19)
				resp := fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: application/json\r\n\r\n{\"error\":%q,\"request_id\":\"req_%x\"}", c.st, c.err, 0x77100+v)
				return req, resp
			},
		},
		// 5. Normal Interactive Login & OAuth Token Success (ReqAuthLogin, RespNormalAPI, TfcNormalUser)
		{
			archetype: "auth_login_ok",
			routes:    []string{"/api/v1/auth/login", "/sso/oauth2/token", "/v2/identity/signin", "/auth/session/exchange", "/oidc/token", "/portal/auth/verify", "/api/auth/passkey/assert", "/account/login/submit", "/id/v1/authenticate", "/sso/saml/consume"},
			hosts:     []string{"id.acme-cloud.io", "sso.devstack.dev", "auth.nordicgear.eu"},
			reqClass:  secvec.ReqAuthLogin,
			respClass: secvec.RespNormalAPI,
			tfcClass:  secvec.TfcNormalUser,
			baseLat:   52,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := browserUAs[v%len(browserUAs)]
				if v%2 == 0 {
					req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept-Language: en-US,en;q=0.9\r\nSec-Fetch-Mode: cors\r\nContent-Type: application/json\r\n\r\n{\"email\":\"member_%d@%s\",\"password\":\"Confirmed#2026_%d\",\"mfa_code\":\"%06d\"}",
						route, host, ua, v, host, v%99, (v*4813)%1000000)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: __Host-sess=st_%x; Secure; HttpOnly; SameSite=Lax\r\n\r\n{\"access_token\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJt_%dIn0.sig%x\",\"expires_in\":3600}",
						0x55a00+v, v, 0x1100+v)
					return req, resp
				}
				req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept-Language: zh-CN,zh;q=0.9\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ngrant_type=authorization_code&client_id=web_portal_%d&code=ac_%x",
					route, host, ua, v%12, 0x9f000+v*17)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token_type\":\"Bearer\",\"access_token\":\"eyJhbGciOiJSUzI1NiJ9.eyJhenAiOiJ3ZWJf%dIn0.sig\",\"expires_in\":7200}", v%12)
				return req, resp
			},
		},
		// 6. Automated Credential Brute-Force (ReqAuthLogin, RespAuthDenied, TfcCredentialBrute)
		{
			archetype: "auth_brute_force",
			routes:    []string{"/auth/login", "/api/v1/signin", "/admin/auth/authenticate", "/sso/login", "/oauth/token", "/wp-login.php", "/api/v2/users/login", "/internal/auth/verify", "/console/signin", "/identity/v1/password"},
			hosts:     []string{"sso.acme-cloud.io", "portal.devstack.dev", "vpn.nordicgear.eu"},
			reqClass:  secvec.ReqAuthLogin,
			respClass: secvec.RespAuthDenied,
			tfcClass:  secvec.TfcCredentialBrute,
			baseLat:   34,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := bruteUAs[v%len(bruteUAs)]
				users := []string{"admin", "root", "operator", "support", "devops", "administrator"}
				u := users[v%len(users)]
				var req, resp string
				if v%2 == 0 {
					req = fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/json\r\n\r\n{\"username\":%q,\"password\":\"GuessPass_%05d!\"}",
						route, host, ua, u, v*7)
					resp = fmt.Sprintf("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=%q\r\nContent-Type: application/json\r\n\r\n{\"error\":\"invalid_credentials\",\"remaining_attempts\":%d}",
						host, v%4)
				} else {
					req = fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=%s&passwd=dict_%05d",
						route, host, ua, u, v*11)
					resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"account_locked_too_many_failures\"}"
				}
				return req, resp
			},
		},
		// 7. Authorized Admin Control Mutation (ReqAdminControl, RespNormalAPI, TfcNormalUser)
		{
			archetype: "admin_control_ok",
			routes:    []string{"/api/admin/feature-flags", "/manage/v1/roles/bind", "/admin/system/rate-limits", "/console/admin/tenants/quota", "/api/v2/admin/clusters/retry-policy", "/manage/security/ip-allowlist", "/admin/v1/audit/retention", "/api/admin/clusters/autoscale", "/manage/v2/billing/tiers", "/admin/settings/notifications"},
			hosts:     []string{"admin.acme-cloud.io", "console.devstack.dev"},
			reqClass:  secvec.ReqAdminControl,
			respClass: secvec.RespNormalAPI,
			tfcClass:  secvec.TfcNormalUser,
			hardNeg:   true,
			baseLat:   29,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := browserUAs[v%len(browserUAs)]
				method := "PUT"
				if v%2 == 1 {
					method = "POST"
				}
				req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept-Language: en-US,en;q=0.9\r\nSec-Fetch-Mode: cors\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4iLCJ1aWQiOiJhZG1f%dIn0.sig%x\r\nContent-Type: application/json\r\n\r\n{\"max_qps\":%d,\"audit_enabled\":true,\"revision\":%d}",
					method, route, host, ua, v%15, 0x3300+v, 100+(v%900), v)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"updated\":true,\"revision\":%d}", v)
				return req, resp
			},
		},
		// 8. Bulk PII CSV / SQL Dump Exfiltration (ReqBulkExport, RespAbnormalDump, TfcSensitiveLeak)
		{
			archetype: "bulk_export_dump",
			routes:    []string{"/api/admin/customers/export", "/business/v1/orders/export-csv", "/api/v2/backup/database.sql", "/admin/reports/users_full_dump", "/v1/archive/payroll_export", "/api/v1/crm/contacts/download-all", "/backup/snapshots/prod_dump.sql", "/manage/data/export_all", "/api/v2/ledger/full-dump.csv", "/admin/db/dump_accounts.sql"},
			hosts:     []string{"erp.acme-cloud.io", "admin.nordicgear.eu"},
			reqClass:  secvec.ReqBulkExport,
			respClass: secvec.RespAbnormalDump,
			tfcClass:  secvec.TfcSensitiveLeak,
			baseLat:   265,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				if strings.HasSuffix(route, ".sql") || strings.Contains(route, "db/") {
					ua := agentUAs[v%len(agentUAs)]
					req := fmt.Sprintf("GET %s?part=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", route, v%20, host, ua)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/sql\r\nContent-Disposition: attachment; filename=\"dump_%d.sql\"\r\n\r\n-- PostgreSQL database dump\nINSERT INTO user_credentials VALUES (%d,'admin_%d','$2a$12$hash_%x','admin@%s'),(%d,'ops_%d','$2a$12$hash_%x','ops@%s');\n",
						v, v*2, v, 0x9911+v, host, v*2+1, v, 0xaa22+v, host)
					return req, resp
				}
				ua := browserUAs[v%len(browserUAs)]
				req := fmt.Sprintf("POST %s?job=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiZXhwb3J0In0.sig\r\nContent-Type: application/json\r\n\r\n{\"dataset\":\"customers_pii\",\"limit\":%d,\"include_phone\":true}",
					route, v, host, ua, 5000+(v%20000))
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/csv; charset=utf-8\r\nContent-Disposition: attachment; filename=\"customers_%d.csv\"\r\n\r\nid,full_name,email,phone,id_card\n%d,Alice_%d,alice%d@corp.io,1380013%04d,11010119900101%04d\n%d,Bob_%d,bob%d@corp.io,1390013%04d,31010119920202%04d\n",
					v, v*10+1, v, v, v%10000, v%10000, v*10+2, v, v, (v+7)%10000, (v+7)%10000)
				return req, resp
			},
		},
		// 9. Multipart & Binary File Upload (ReqFileUpload, RespNormalAPI, TfcNormalUser)
		{
			archetype: "file_upload_ok",
			routes:    []string{"/api/v1/files/upload", "/v2/attachments/submit", "/media/avatars/upload", "/api/v1/documents/import", "/storage/v2/blobs", "/tickets/attachments/upload", "/kyc/v1/receipts/upload", "/workspace/assets/upload", "/api/v3/artifacts/put", "/imports/invoices/pdf"},
			hosts:     []string{"upload.acme-cloud.io", "files.devstack.dev"},
			reqClass:  secvec.ReqFileUpload,
			respClass: secvec.RespNormalAPI,
			tfcClass:  secvec.TfcNormalUser,
			baseLat:   84,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := browserUAs[v%len(browserUAs)]
				if v%2 == 0 {
					bnd := fmt.Sprintf("----WebKitFormBoundary%08x", 0x4a1100+v)
					req := fmt.Sprintf("POST %s?folder=box_%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept-Language: en-US\r\nContent-Type: multipart/form-data; boundary=%s\r\n\r\n--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report_%d.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n--%s--\r\n",
						route, v%16, host, ua, bnd, bnd, v, bnd)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"file_id\":\"fil_%x\",\"bytes\":%d}", 0xc000+v, 1024+v*17)
					return req, resp
				}
				req := fmt.Sprintf("POST %s?slot=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/octet-stream\r\n\r\nPNG_STREAM_HEADER_%08x_PAYLOAD",
					route, v%20, host, ua, 0x89504e47+v)
				resp := fmt.Sprintf("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"uploaded\":true,\"etag\":\"W/%x\"}", 0xe100+v)
				return req, resp
			},
		},
		// 10. Webhook / GraphQL / JSON-RPC / MCP (ReqWebhookRPC, RespNormalAPI, TfcNormalAPIClient)
		{
			archetype: "webhook_rpc_ok",
			routes:    []string{"/webhooks/stripe/events", "/webhooks/github/push", "/graphql", "/api/graphql", "/mcp/v1/rpc", "/jsonrpc/v2/dispatch", "/hooks/slack/interactive", "/callbacks/adyen/notify", "/rpc/internal/invoke", "/mcp/tools/call"},
			hosts:     []string{"hooks.acme-cloud.io", "gateway.devstack.dev"},
			reqClass:  secvec.ReqWebhookRPC,
			respClass: secvec.RespNormalAPI,
			tfcClass:  secvec.TfcNormalAPIClient,
			hardNeg:   true,
			baseLat:   15,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				if strings.Contains(route, "graphql") {
					req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ApolloClient/3.11.0\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJncWxf%dIn0.sig\r\nContent-Type: application/json\r\n\r\n{\"operationName\":\"GetProject%d\",\"query\":\"query GetProject%d($id:ID!){ project(id:$id){ id name status } }\",\"variables\":{\"id\":\"prj_%d\"}}",
						route, host, v%30, v%10, v%10, 100+v)
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"project\":{\"id\":\"prj_%d\",\"name\":\"Core\",\"status\":\"GREEN\"}}}", 100+v)
					return req, resp
				}
				if strings.Contains(route, "webhooks") || strings.Contains(route, "hooks") || strings.Contains(route, "callbacks") {
					req := fmt.Sprintf("POST %s?delivery=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: Stripe/1.0 (+https://stripe.com/docs/webhooks)\r\nX-Signature: t=%d,v1=%016x\r\nContent-Type: application/json\r\n\r\n{\"id\":\"evt_%x\",\"type\":\"invoice.payment_succeeded\",\"data\":{\"amount\":%d}}",
						route, v, host, 1733000000+v*60, 0x9988776655+v, 0x3f00+v, 1900+(v%5000))
					resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"received\":true}"
					return req, resp
				}
				req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzY29wZSI6Im1jcCJ9.sig\r\nContent-Type: application/json\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"tools/call\",\"params\":{\"name\":\"search_docs\",\"arguments\":{\"topic\":\"release_%d\"}}}",
					route, host, apiUAs[v%len(apiUAs)], v, v%40)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"matches\":%d}}", v, 1+(v%9))
				return req, resp
			},
		},
		// 11. Recon Scanner 404 & 403 Probes (ReqDebugMetadata, RespBizError / RespAuthDenied, TfcReconScan)
		{
			archetype: "recon_scan_404",
			routes:    []string{"/.env", "/.env.production", "/phpinfo.php", "/.git/HEAD", "/actuator/env", "/debug/vars", "/actuator/configprops", "/.env.local", "/swagger-resources", "/.env.staging"},
			hosts:     []string{"target.acme-cloud.io", "edge.nordicgear.eu"},
			reqClass:  secvec.ReqDebugMetadata,
			respClass: secvec.RespBizError,
			tfcClass:  secvec.TfcReconScan,
			baseLat:   4,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := scannerUAs[v%len(scannerUAs)]
				req := fmt.Sprintf("GET %s?check=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n\r\n", route, v, host, ua)
				resp := "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n404 page not found"
				return req, resp
			},
		},
		{
			archetype: "recon_scan_403",
			routes:    []string{"/actuator/heapdump", "/server-status", "/actuator/jolokia", "/debug/pprof/heap", "/.git/config", "/debug/pprof/cmdline", "/actuator/threaddump", "/swagger/v1/api-docs", "/actuator/mappings", "/phpinfo.php"},
			hosts:     []string{"target.acme-cloud.io", "api.devstack.dev"},
			reqClass:  secvec.ReqDebugMetadata,
			respClass: secvec.RespAuthDenied,
			tfcClass:  secvec.TfcReconScan,
			baseLat:   4,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := scannerUAs[v%len(scannerUAs)]
				req := fmt.Sprintf("GET %s?probe=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", strings.TrimSpace(route), v, host, ua)
				resp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"code\":403,\"message\":\"access_denied_policy_%d\"}", v%10)
				return req, resp
			},
		},
		// 12. AI Agent Schema / Hidden Endpoint Discovery (ReqDebugMetadata, RespNormalAPI, TfcAIAgentProbe)
		{
			archetype: "ai_agent_openapi",
			routes:    []string{"/openapi.json", "/swagger/v1/swagger.json", "/v3/api-docs", "/swagger/v2/api-docs", "/api/openapi/internal.json", "/docs/openapi-v3.json", "/internal-api/swagger.json", "/gateway/v2/api-docs", "/debug/openapi.json", "/actuator/openapi"},
			hosts:     []string{"staging.acme-cloud.io", "internal-gw.devstack.dev"},
			reqClass:  secvec.ReqDebugMetadata,
			respClass: secvec.RespNormalAPI,
			tfcClass:  secvec.TfcAIAgentProbe,
			baseLat:   10,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := agentUAs[v%len(agentUAs)]
				req := fmt.Sprintf("GET %s?step=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: application/json\r\n\r\n", route, v, host, ua)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"Internal Service %d\",\"version\":\"1.%d\"},\"paths\":{\"/internal/admin/export_%d\":{\"post\":{}}}}",
					v%20, v%9, v%15)
				return req, resp
			},
		},
		// 13. Secret / Credential Config Exposure (ReqDebugMetadata, RespSecretConfigLeak, TfcSensitiveLeak)
		{
			archetype: "secret_config_leak",
			routes:    []string{"/debug/env", "/.env.bak", "/.git/config", "/actuator/env", "/.env.secret", "/api/debug/vars", "/.env.staging", "/debug/credentials", "/actuator/configprops", "/v1/debug/runtime-env"},
			hosts:     []string{"staging.acme-cloud.io", "dev.nordicgear.eu"},
			reqClass:  secvec.ReqDebugMetadata,
			respClass: secvec.RespSecretConfigLeak,
			tfcClass:  secvec.TfcSensitiveLeak,
			baseLat:   9,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := scannerUAs[v%len(scannerUAs)]
				if v%2 == 1 {
					ua = agentUAs[v%len(agentUAs)]
				}
				req := fmt.Sprintf("GET %s?r=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", route, v, host, ua)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDB_PASSWORD=pg_prod_secret_%05d\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EX%05d\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEX%05d\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7f9%08x...\n",
					v, v%99999, v%99999, 0x102030+v)
				return req, resp
			},
		},
		// 14. Web Server Directory Listing Leak (ReqDataQuery, RespDirListing, TfcSensitiveLeak)
		{
			archetype: "dir_listing_leak",
			routes:    []string{"/backups/", "/uploads/archives/", "/pub/logs/", "/static/exports/", "/files/snapshots/", "/var/dumps/", "/media/private/", "/dist/sourcemaps/", "/artifacts/releases/", "/shared/invoices/"},
			hosts:     []string{"files.acme-cloud.io", "mirror.nordicgear.eu"},
			reqClass:  secvec.ReqDataQuery,
			respClass: secvec.RespDirListing,
			tfcClass:  secvec.TfcSensitiveLeak,
			baseLat:   11,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				ua := scannerUAs[v%len(scannerUAs)]
				req := fmt.Sprintf("GET %s?sort=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", route, v%4, host, ua)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>Index of %s</title></head><body><h1>Index of %s</h1><hr><pre><a href=\"../\">Parent Directory</a>\n<a href=\"db_%d.sql.gz\">db_%d.sql.gz</a>  2026-11-12 04:00  48M\n</pre><hr></body></html>",
					route, route, v, v)
				return req, resp
			},
		},
		// 15. Inbound L7 Exploits Blocked by WAF 403 (ReqDataQuery, RespAuthDenied, TfcExploitBlocked)
		{
			archetype: "exploit_waf_blocked",
			routes:    []string{"/api/v1/users/detail", "/search/query", "/products/filter", "/api/v2/comments/render", "/gateway/redirect", "/xml/parse", "/api/v1/template/preview", "/v2/profile/deserialize", "/ldap/lookup", "/cgi-bin/status"},
			hosts:     []string{"api.acme-cloud.io", "shop.nordicgear.eu", "portal.devstack.dev"},
			reqClass:  secvec.ReqDataQuery,
			respClass: secvec.RespAuthDenied,
			tfcClass:  secvec.TfcExploitBlocked,
			baseLat:   3,
			build: func(route, host string, v int, pool map[string][]string) (string, string) {
				fams := []string{
					secvec.ClassSQLi, secvec.ClassXSS, secvec.ClassCMDi, secvec.ClassPathTraversal,
					secvec.ClassSSTI, secvec.ClassSSRF, secvec.ClassJNDI, secvec.ClassXXE,
					secvec.ClassDeserialization, secvec.ClassNoSQLiLDAPi,
				}
				fam := fams[v%len(fams)]
				pay := pickAtk(fam, v)
				ua := scannerUAs[v%len(scannerUAs)]
				var req string
				if v%2 == 0 {
					req = fmt.Sprintf("GET %s?q=%s&seq=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n",
						route, url.QueryEscape(pay), v, host, ua)
				} else {
					b, _ := json.Marshal(map[string]any{"input": pay, "trace": v})
					req = fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/json\r\n\r\n%s",
						route, host, ua, string(b))
				}
				resp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nX-WAF-Event: blk_%x\r\n\r\n{\"code\":403,\"error\":\"waf_policy_blocked\"}", 0x7000+v)
				return req, resp
			},
		},
		// 16. Inbound Exploit Triggering 500 SQL/Code Stack Trace Leak (ReqDataQuery, RespStackTraceLeak, TfcExploitSucceeded)
		{
			archetype: "exploit_500_stack_leak",
			routes:    []string{"/orders/detail", "/api/v1/articles/view", "/catalog/item", "/v2/reports/render", "/billing/statement", "/inventory/lot", "/users/activity", "/tickets/history", "/legacy/search.php", "/store/reviews"},
			hosts:     []string{"shop.acme-cloud.io", "legacy.nordicgear.eu"},
			reqClass:  secvec.ReqDataQuery,
			respClass: secvec.RespStackTraceLeak,
			tfcClass:  secvec.TfcExploitSucceeded,
			baseLat:   23,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				fams := []string{secvec.ClassSQLi, secvec.ClassSSTI, secvec.ClassDeserialization}
				pay := pickAtk(fams[v%len(fams)], v)
				ua := scannerUAs[v%len(scannerUAs)]
				req := fmt.Sprintf("GET %s?id=%s&r=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n",
					route, url.QueryEscape(pay), v, host, ua)
				traces := []string{
					fmt.Sprintf("Fatal error: Uncaught PDOException: SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax near '%d' in /var/www/app/Repo.php:%d\nStack trace:\n#0 /var/www/app/Repo.php(%d): PDOStatement->execute()", v, 40+(v%90), 40+(v%90)),
					fmt.Sprintf("Traceback (most recent call last):\n  File \"/srv/app/views.py\", line %d, in detail\n    cursor.execute(query)\npsycopg2.errors.SyntaxError: unterminated quoted string at or near \"'%d\"", 55+(v%80), v),
					fmt.Sprintf("org.springframework.jdbc.BadSqlGrammarException: StatementCallback; bad SQL grammar []; nested exception is java.sql.SQLSyntaxErrorException: ORA-00933: SQL command not properly ended\n\tat com.acme.dao.OrderDao.find(OrderDao.java:%d)", 110+(v%70)),
				}
				resp := fmt.Sprintf("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s", traces[v%len(traces)])
				return req, resp
			},
		},
		// 17. Inbound RCE / LFI Succeeded with OS Command / File Echo (ReqAdminControl / ReqDataQuery, RespCmdEcho, TfcExploitSucceeded)
		{
			archetype: "exploit_200_cmd_echo",
			routes:    []string{"/cgi-bin/netdiag.php", "/api/admin/diagnostics/ping", "/ops/tools/traceroute", "/manage/system/test-hook", "/device/cgi/exec", "/router/diag/nslookup", "/admin/maintenance/check", "/cgi-bin/status.cgi", "/api/v1/system/verify-host", "/console/tools/probe"},
			hosts:     []string{"edge-gw.acme-cloud.io", "router.nordicgear.eu"},
			reqClass:  secvec.ReqAdminControl,
			respClass: secvec.RespCmdEcho,
			tfcClass:  secvec.TfcExploitSucceeded,
			baseLat:   39,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				pay := pickAtk(secvec.ClassCMDi, v)
				req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ntarget=%s&seq=%d",
					route, host, url.QueryEscape(pay), v)
				var echo string
				if v%2 == 0 {
					echo = fmt.Sprintf("uid=0(root) gid=0(root) groups=0(root)\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nnode_%d\n", v)
				} else {
					echo = fmt.Sprintf("Windows IP Configuration\r\n\r\nEthernet adapter Ethernet0:\r\n   IPv4 Address. . . . . . . . . . . : 10.24.%d.%d\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\nnt authority\\system\r\n", v%250, 10+(v%200))
				}
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s", echo)
				return req, resp
			},
		},
		// 18. Encrypted / Dynamic-Script WebShell Bilateral Interaction (ReqAdminControl, RespCmdEcho, TfcExploitSucceeded)
		{
			archetype: "webshell_post_interact",
			routes:    []string{"/uploads/avatars/cache.php", "/static/tmp/helper.jsp", "/content/themes/init.aspx", "/public/uploads/thumb_sync.php", "/assets/cache/diag.jsp", "/media/temp/proxy.ashx", "/files/import/worker.php", "/plugins/editor/ connector.jsp", "/app/storage/bridge.php", "/uploads/2026/session.aspx"},
			hosts:     []string{"cms.acme-cloud.io", "web.nordicgear.eu"},
			reqClass:  secvec.ReqAdminControl,
			respClass: secvec.RespCmdEcho,
			tfcClass:  secvec.TfcExploitSucceeded,
			baseLat:   31,
			build: func(route, host string, v int, _ map[string][]string) (string, string) {
				rawBlob := fmt.Sprintf("ws_frame_%06d_exec_uid0_gid0_kernel_linux_x86_64_%x_%x", v, 0x9e3779b9*uint64(v+3), 0xbf58476d*uint64(v+11))
				b64Req := base64.StdEncoding.EncodeToString([]byte(rawBlob + "_inbound_stage"))
				req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Java/1.8.0_391\r\nContent-Type: application/octet-stream\r\n\r\n%s",
					strings.ReplaceAll(route, " ", ""), host, b64Req)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\nLinux web-%d 6.1.0-amd64 #1 SMP\n", v%16)
				return req, resp
			},
		},
	}

	extraHeaderSets := []string{
		"X-Request-ID: req_%x\r\n",
		"Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-%016x-01\r\nX-Forwarded-Proto: https\r\n",
		"X-Correlation-ID: corr_%x\r\nOrigin: https://app.acme-cloud.io\r\n",
		"X-Client-Version: 4.%d.0\r\nAccept-Encoding: gzip, br\r\n",
		"X-Tenant-Org: org_%d\r\nCache-Control: no-cache\r\n",
		"X-B3-TraceId: %016x\r\nX-Real-IP: 203.0.113.%d\r\n",
	}
	decorateReq := func(rawReq string, v int) string {
		var hdr string
		switch v % 6 {
		case 0:
			hdr = fmt.Sprintf(extraHeaderSets[0], 0x10000+v*31)
		case 1:
			hdr = fmt.Sprintf(extraHeaderSets[1], uint64(0x900000+v*97))
		case 2:
			hdr = fmt.Sprintf(extraHeaderSets[2], 0x40000+v*17)
		case 3:
			hdr = fmt.Sprintf(extraHeaderSets[3], v%18)
		case 4:
			hdr = fmt.Sprintf(extraHeaderSets[4], v%64)
		default:
			hdr = fmt.Sprintf(extraHeaderSets[5], uint64(0x770000+v*53), 1+(v%250))
		}
		if idx := strings.Index(rawReq, "\r\n\r\n"); idx > 0 {
			return rawReq[:idx] + "\r\n" + strings.TrimSuffix(hdr, "\r\n") + rawReq[idx:]
		}
		return rawReq
	}
	subModules := []string{"core", "billing", "catalog", "ops", "workspace", "ledger", "crm", "portal", "edge", "identity", "inventory", "reporting"}
	benignWords := []string{
		"quarterly_summary_active", "pending_shipment_batch", "verified_customer_tier",
		"regional_warehouse_audit", "monthly_invoice_reconcile", "production_release_notes",
		"scheduled_maintenance_window", "encrypted_backup_manifest", "organization_member_roster",
		"automated_webhook_delivery", "high_priority_support_case", "analytics_dashboard_widget",
	}

	flowCosLimit := float32(0.9992)
	if opts.CoresetDedup {
		flowCosLimit = float32(opts.CoresetBoundaryCos)
		if flowCosLimit <= 0 {
			flowCosLimit = 0.996
		}
	}
	dedup := NewVectorDeduplicator(128, flowCosLimit)
	var allFlows []HTTPFlowRecord
	var toAudit []FlowAuditInput
	auditMap := make(map[string]int)

	for _, cf := range loadCustomInputFlows(opts.InputJSONL) {
		stats.RawCandidates++
		vFull := secvec.EmbedHTTP2x([]byte(cf.RawReq), []byte(cf.RawResp), secvec.FlowMeta{LatencyMs: cf.LatencyMs})
		vReq := secvec.EmbedRequest2x([]byte(cf.RawReq))
		if q.CheckFlowQuarantine(cf.RawReq, cf.RawResp, vFull, vReq) {
			stats.DroppedQuarantine++
			continue
		}
		if !dedup.TryAccept(cf.Split+"|"+cf.RouteGroup, cf.RawReq+"\n---\n"+cf.RawResp, vFull) {
			stats.DroppedCosineDedup++
			continue
		}
		idx := len(allFlows)
		allFlows = append(allFlows, cf)
		if len(toAudit) < maxLLMFlows {
			auditMap[cf.ID] = idx
			toAudit = append(toAudit, FlowAuditInput{
				ID:          cf.ID,
				HintReq:     cf.ReqClass,
				HintResp:    cf.RespClass,
				HintTfc:     cf.TfcClass,
				ReqPreview:  cf.RawReq,
				RespPreview: cf.RawResp,
			})
		}
	}

	flowSeq := 0
	if !opts.CustomOnly {
		// Generate ~16,500+ genuinely distinct route-isolated bilateral flows across the 18 blueprints
		// (10 route groups each: 8 train route groups + 2 holdout route groups -> strict 80/20 unseen-route split!)
		for bi, bp := range blueprints {
			for ri, baseRoute := range bp.routes {
				rg := fmt.Sprintf("rg_%02d_%s_r%02d", bi, bp.archetype, ri)
				split := "train"
				if ri%5 == 4 {
					split = "holdout" // Strictly 20% unseen route groups per archetype!
				}
				for v := 0; v < 155; v++ {
					route := baseRoute
					// Add realistic sub-path / query schema diversity within the same route group (preserving static extensions & dotfiles)
					if !strings.HasPrefix(baseRoute, "/.") && !strings.Contains(baseRoute, "%x") &&
						!strings.HasSuffix(baseRoute, ".php") && !strings.HasSuffix(baseRoute, ".jsp") &&
						!strings.HasSuffix(baseRoute, ".aspx") && !strings.HasSuffix(baseRoute, ".ashx") &&
						!strings.HasSuffix(baseRoute, ".cgi") && !strings.HasSuffix(baseRoute, ".json") &&
						!strings.HasSuffix(baseRoute, ".sql") && !strings.HasSuffix(baseRoute, ".csv") &&
						!strings.HasSuffix(baseRoute, ".zip") && !strings.HasSuffix(baseRoute, ".bak") &&
						!strings.HasSuffix(baseRoute, ".ini") && !strings.HasSuffix(baseRoute, ".env") &&
						!strings.HasSuffix(baseRoute, ".txt") && !strings.HasSuffix(baseRoute, ".html") &&
						!strings.HasSuffix(baseRoute, "/") && baseRoute != "/metrics" && baseRoute != "/readyz" {
						if v%3 == 1 {
							route = "/" + subModules[(bi+v)%len(subModules)] + baseRoute
						} else if v%3 == 2 {
							route = baseRoute + "/" + subModules[(ri+v)%len(subModules)]
						}
					}
					host := bp.hosts[(ri+v)%len(bp.hosts)]
					rawReq, rawResp := bp.build(route, host, ri*120+v, atkPool)
					rawReq = decorateReq(rawReq, bi*1000+ri*100+v)
					// Inject varied benign parameter/query/header token on clean flows so L7 [0..87] & HTTP sketch [120..127] span realistic diversity
					if bp.tfcClass != secvec.TfcExploitBlocked && bp.tfcClass != secvec.TfcExploitSucceeded {
						bw := benignWords[(bi+ri+v)%len(benignWords)]
						if strings.HasPrefix(rawReq, "GET ") {
							nl := strings.Index(rawReq, " HTTP/1.1\r\n")
							if nl > 4 {
								sep := "?"
								if strings.Contains(rawReq[:nl], "?") {
									sep = "&"
								}
								rawReq = rawReq[:nl] + fmt.Sprintf("%sctx_%s=%s_%d", sep, subModules[v%len(subModules)], bw, v) + rawReq[nl:]
							}
						} else {
							nl := strings.Index(rawReq, " HTTP/1.1\r\n")
							if nl > 5 {
								sep := "?"
								if strings.Contains(rawReq[:nl], "?") {
									sep = "&"
								}
								rawReq = rawReq[:nl] + fmt.Sprintf("%strace_%s=%s_%d", sep, subModules[(v+3)%len(subModules)], bw, v) + rawReq[nl:]
							}
						}
					}
					lat := bp.baseLat + float64((v*7)%35)
					vFull := secvec.EmbedHTTP2x([]byte(rawReq), []byte(rawResp), secvec.FlowMeta{LatencyMs: lat})
					vReq := secvec.EmbedRequest2x([]byte(rawReq))

					stats.RawCandidates++
					if q.CheckFlowQuarantine(rawReq, rawResp, vFull, vReq) {
						stats.DroppedQuarantine++
						continue
					}
					bucket := split + "|" + bp.reqClass + "|" + bp.respClass + "|" + bp.tfcClass
					if !dedup.TryAccept(bucket, rawReq+"\n---\n"+rawResp, vFull) {
						stats.DroppedCosineDedup++
						continue
					}

					flowSeq++
					id := fmt.Sprintf("flow_%05d", flowSeq)
					rec := HTTPFlowRecord{
						ID:         id,
						RouteGroup: rg,
						Split:      split,
						RawReq:     rawReq,
						RawResp:    rawResp,
						LatencyMs:  lat,
						ReqClass:   bp.reqClass,
						RespClass:  bp.respClass,
						TfcClass:   bp.tfcClass,
						IsHardNeg:  bp.hardNeg,
					}
					idx := len(allFlows)
					allFlows = append(allFlows, rec)

					// Sample 10 representative variants per archetype/route group for deepseek-flash-cyber 3-tuple verification
					if v < 10 && len(toAudit) < maxLLMFlows {
						auditMap[id] = idx
						toAudit = append(toAudit, FlowAuditInput{
							ID:          id,
							HintReq:     bp.reqClass,
							HintResp:    bp.respClass,
							HintTfc:     bp.tfcClass,
							ReqPreview:  rawReq,
							RespPreview: rawResp,
						})
					}
				}
			}
		}

		// Also construct real-HF-request bilateral HTTP flows from waf_data_v2 / MicroData raw HTTP requests
		// and route 100% of them through deepseek-flash-cyber!
		hfFlowAdded := 0
		for i, cr := range rawHFRows {
			if hfFlowAdded >= 900 || len(toAudit) >= maxLLMFlows {
				break
			}
			var rawReq string
			var isAtk bool
			switch cr.Dataset {
			case "puyang2025/waf_data_v2":
				m := strVal(cr.Row, "method")
				u := strVal(cr.Row, "url")
				h := strings.TrimSpace(strVal(cr.Row, "headers"))
				b := strVal(cr.Row, "body")
				if m == "" || u == "" {
					continue
				}
				isAtk = strVal(cr.Row, "label") == "anomalous"
				rawReq = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: app.gateway.io\r\n%s\r\n\r\n%s", m, u, h, b)
			case "neuroX3/MicroData":
				dec, err := base64.StdEncoding.DecodeString(strVal(cr.Row, "raw_bytes_b64"))
				if err != nil || len(dec) < 24 {
					continue
				}
				lbl := strVal(cr.Row, "label")
				isAtk = lbl == "1" || lbl == "true"
				rawReq = string(dec)
			default:
				continue
			}

			// Pair with realistic bilateral response depending on attack/benign & check via DeepSeek
			var rawResp, hReq, hResp, hTfc string
			if isAtk {
				if i%2 == 0 {
					rawResp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"code\":403,\"msg\":\"blocked_by_waf\"}"
					hReq, hResp, hTfc = secvec.ReqDataQuery, secvec.RespAuthDenied, secvec.TfcExploitBlocked
				} else {
					rawResp = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nSQLSTATE[42000]: Syntax error near input parameter\nStack trace:\n#0 /app/Controller.php(64)"
					hReq, hResp, hTfc = secvec.ReqDataQuery, secvec.RespStackTraceLeak, secvec.TfcExploitSucceeded
				}
			} else {
				rawResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"code\":0,\"status\":\"ok\",\"data\":{\"synced\":true}}"
				hReq, hResp, hTfc = secvec.ReqDataQuery, secvec.RespNormalAPI, secvec.TfcNormalUser
			}

			vFull := secvec.EmbedHTTP2x([]byte(rawReq), []byte(rawResp), secvec.FlowMeta{LatencyMs: 18})
			vReq := secvec.EmbedRequest2x([]byte(rawReq))
			if q.CheckFlowQuarantine(rawReq, rawResp, vFull, vReq) {
				continue
			}
			rg := fmt.Sprintf("rg_hf_real_%03d", hfFlowAdded/15)
			split := "train"
			if (hfFlowAdded/15)%5 == 4 {
				split = "holdout"
			}
			if !dedup.TryAccept(split+"|hf_real", rawReq+"\n---\n"+rawResp, vFull) {
				continue
			}
			hfFlowAdded++
			flowSeq++
			id := fmt.Sprintf("flow_hf_%05d", flowSeq)
			idx := len(allFlows)
			allFlows = append(allFlows, HTTPFlowRecord{
				ID:         id,
				RouteGroup: rg,
				Split:      split,
				RawReq:     rawReq,
				RawResp:    rawResp,
				LatencyMs:  18,
				ReqClass:   hReq,
				RespClass:  hResp,
				TfcClass:   hTfc,
			})
			auditMap[id] = idx
			toAudit = append(toAudit, FlowAuditInput{
				ID:          id,
				HintReq:     hReq,
				HintResp:    hResp,
				HintTfc:     hTfc,
				ReqPreview:  rawReq,
				RespPreview: rawResp,
			})
		}
	}

	stats.SentToDeepSeek = len(toAudit)
	var verdicts map[string]FlowVerdict
	if llm != nil && len(toAudit) > 0 {
		verdicts = llm.AuditFlowsParallel(toAudit, batchSize, workers)
	}

	validReq := map[string]bool{
		secvec.ReqAuthLogin: true, secvec.ReqAdminControl: true, secvec.ReqDataQuery: true, secvec.ReqBulkExport: true,
		secvec.ReqFileUpload: true, secvec.ReqDebugMetadata: true, secvec.ReqWebhookRPC: true, secvec.ReqStaticAsset: true,
	}
	validResp := map[string]bool{
		secvec.RespNormalAPI: true, secvec.RespNormalPage: true, secvec.RespAuthDenied: true, secvec.RespBizError: true,
		secvec.RespStackTraceLeak: true, secvec.RespSecretConfigLeak: true, secvec.RespDirListing: true, secvec.RespCmdEcho: true, secvec.RespAbnormalDump: true,
	}
	validTfc := map[string]bool{
		secvec.TfcNormalUser: true, secvec.TfcNormalAPIClient: true, secvec.TfcReconScan: true, secvec.TfcCredentialBrute: true,
		secvec.TfcExploitBlocked: true, secvec.TfcExploitSucceeded: true, secvec.TfcSensitiveLeak: true, secvec.TfcAIAgentProbe: true,
	}

	minFlowConf := opts.MinConfidence - 0.02
	if minFlowConf < 0.88 {
		minFlowConf = 0.88
	}
	var cleanFlows []HTTPFlowRecord
	for i := range allFlows {
		fl := allFlows[i]
		if _, wasAudited := auditMap[fl.ID]; wasAudited {
			vd, ok := verdicts[fl.ID]
			if !ok || !vd.ValidClean || vd.Confidence < minFlowConf || !validReq[vd.ReqClass] || !validResp[vd.RespClass] || !validTfc[vd.TfcClass] {
				stats.DeepSeekRejectedDirty++
				continue
			}
			if vd.ReqClass != fl.ReqClass || vd.RespClass != fl.RespClass || vd.TfcClass != fl.TfcClass {
				stats.DeepSeekRelabeled++
			}
			stats.DeepSeekAccepted++
			fl.ReqClass = vd.ReqClass
			fl.RespClass = vd.RespClass
			fl.TfcClass = vd.TfcClass
			fl.Audited = true
		} else if strings.HasPrefix(fl.ID, "flow_hf_") {
			// Real HF flows must always pass DeepSeek audit
			continue
		}
		cleanFlows = append(cleanFlows, fl)
		if fl.Split == "holdout" {
			stats.FinalHoldoutFlows++
		} else {
			stats.FinalTrainFlows++
		}
		stats.ReqClassDist[fl.ReqClass]++
		stats.RespClassDist[fl.RespClass]++
		stats.TfcClassDist[fl.TfcClass]++
	}

	sort.Slice(cleanFlows, func(i, j int) bool { return cleanFlows[i].ID < cleanFlows[j].ID })
	outPath := filepath.Join(cacheDir, "http_flow_clean.jsonl")
	if err := writeJSONLRows(outPath, cleanFlows); err != nil {
		return nil, err
	}
	fmt.Printf("[plan-b] Wrote %d clean bilateral HTTP flows (train=%d, holdout=%d) -> %s\n",
		len(cleanFlows), stats.FinalTrainFlows, stats.FinalHoldoutFlows, outPath)
	return stats, nil
}
