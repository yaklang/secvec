//go:build minirehs_regions

package main

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

func (g *generator) buildN1() {
	routes := []string{"/portal/articles", "/api/v1/catalog/search", "/shop/featured", "/docs/handbook", "/api/v1/documents/preview", "/api/v1/forms/submit"}
	for i := 0; i < 72; i++ {
		r := g.startScenario("N1", "N1_multi_user", "synthetic:n1", i, -1)
		normal := g.normalPools[poolForSplit(r.split)]
		users := 3 + i%5
		perUser := 2 + (i/3)%3
		if i%5 == 0 {
			users = 5 + i%4
			perUser = 6 + i%3
		}
		route := routes[i%len(routes)]
		host := "portal.example.com"
		if route == "/api/v1/forms/submit" || route == "/api/v1/documents/preview" {
			host = "api.example.com"
		}
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+1, 0, 0, func(u, k int, headers, payload string) []byte {
				return benignPageRequest(host, route, payload, i*100+k, headers)
			})
		}
		idx := 0
		total := users * perUser
		for p := 0; p < perUser; p++ {
			for u := 0; u < users; u++ {
				delay := mixedDelayMs(r.groupID*1009 + uint64(idx)*37)
				_ = delay
				payload := pickSample(normal, i*131+u*17+p*7)
				prof, auth := benignProfileSelectors(i*13 + u)
				headers := clientHeaders(prof, r.groupID, u, auth)
				raw := benignPageRequest(host, route, payload, i*100+idx, headers)
				status, lat := benignStatus(r.groupID, uint64(i*97+u*13+p*7))
				status, lat = gateStatus(r.requestOnly, status, lat)
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 50 + float64(idx)*240 + float64(int(hashU(r.groupID+uint64(idx)*41)*120)), ClientIP: ip4(203, 0, 113, 20+u).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
				idx++
			}
		}
		_ = total
		r.finish(rec, ViewMaskAll, false)
	}
	for i := 0; i < 20; i++ {
		r := g.startScenario("N1", "N1_single_user", "synthetic:n1", i+100, -1)
		normal := g.normalPools[poolForSplit(r.split)]
		route := routes[i%len(routes)]
		host := "portal.example.com"
		packets := 4 + i%9
		prof, auth := benignProfileSelectors(i + 3)
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 100) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+3, 0, 0, func(u, k int, headers, payload string) []byte {
				return benignPageRequest(host, route, payload, i*50+k, headers)
			})
		}
		for k := 0; k < packets; k++ {
			payload := pickSample(normal, i*79+k*11)
			raw := benignPageRequest(host, route, payload, i*50+k, clientHeaders(prof, r.groupID, 0, auth))
			status, lat := benignStatus(r.groupID, uint64(i*83+k))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 60 + float64(k)*310 + float64(int(hashU(r.groupID+uint64(k)*43)*140)), ClientIP: ip4(203, 0, 113, 40+i%10).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
		}
		r.finish(rec, ViewMaskAll, false)
	}
	for i := 0; i < 20; i++ {
		r := g.startScenario("N1", "N1_api_form", "synthetic:n1", i+200, -1)
		normal := g.normalPools[poolForSplit(r.split)]
		users := 2 + i%4
		route := "/api/v1/documents/preview"
		if i%2 == 0 {
			route = "/api/v1/forms/submit"
		}
		prof, auth := benignProfileSelectors(i + 7)
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 200) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+5, 0, 0, func(u, k int, headers, payload string) []byte {
				return benignPageRequest("api.example.com", route, payload, i*30+k, headers)
			})
		}
		total := (2 + i%3) * users
		idx := 0
		for p := 0; p < 2+i%3; p++ {
			for u := 0; u < users; u++ {
				payload := pickSample(normal, i*97+u*13+p*5)
				headers := clientHeaders(prof, r.groupID, u, auth)
				raw := benignPageRequest("api.example.com", route, payload, i*30+idx, headers)
				status, lat := benignStatus(r.groupID, uint64(i*67+u*11+p))
				status, lat = gateStatus(r.requestOnly, status, lat)
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 70 + float64(idx)*280 + float64(int(hashU(r.groupID+uint64(idx)*47)*100)), ClientIP: ip4(198, 51, 100, 30+u).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
				idx++
			}
		}
		_ = total
		r.finish(rec, ViewMaskAll, false)
	}
	paths := []string{"/robots.txt", "/products/catalog", "/articles/handbook", "/sitemap.xml"}
	for i := 0; i < 20; i++ {
		r := g.startScenario("N1", "N1_compliant_crawler", "synthetic:n1", i+300, -1)
		route := paths[i%len(paths)]
		uaPool := g.c.pools[poolForSplit(r.split)].crawlerUA
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 300) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+7, 0, 0, func(u, k int, headers, payload string) []byte {
				return rawGET("shop.example.com", route, headers)
			})
		}
		rounds := 3 + i%5
		for k := 0; k < rounds; k++ {
			ua := pickString(uaPool, i*7+k)
			headers := "User-Agent: " + ua + "\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.5\r\n\r\n"
			status, lat := benignStatus(r.groupID, uint64(i*31+k*17))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 80 + float64(k)*420, ClientIP: ip4(198, 51, 100, 110+i%5).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET("shop.example.com", route, headers))})
		}
		r.finish(rec, ViewMaskAll, false)
	}
	for i := 0; i < 16; i++ {
		r := g.startScenario("N1", "N1_payload_observe", "synthetic:n1", i+400, -1)
		normal := g.normalPools[poolForSplit(r.split)]
		prof, auth := benignProfileSelectors(i + 11)
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 400) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+9, 0, 0, func(u, k int, headers, payload string) []byte {
				return rawGET("api.example.com", "/api/v1/payload/analyze?doc=preview", headers)
			})
		}
		packets := 4 + i%5
		for k := 0; k < packets; k++ {
			payload := pickSample(normal, i*101+k*19)
			status, lat := benignStatus(r.groupID, uint64(i*29+k*13))
			status, lat = gateStatus(r.requestOnly, status, lat)
			_ = auth
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 90 + float64(k)*330, ClientIP: ip4(198, 51, 100, 150+i%9).String(), StatusCode: status, LatencyMs: lat, RawRequest: payload, PayloadOnly: true})
		}
		_ = prof
		r.finish(rec, ViewMaskAll, false)
	}
}
func (g *generator) buildN2() {
	// N2-1 SPA asset burst.
	assets := []string{"/static/app.v5.js", "/static/vendor.js", "/static/style.css", "/assets/img/logo.png", "/api/v1/catalog?page=1", "/api/v1/cart", "/api/v1/notifications", "/assets/font.woff2", "/static/theme.css", "/api/v1/account/preferences", "/assets/icon.svg", "/static/chunk-42.js"}
	for i := 0; i < 24; i++ {
		r := g.startScenario("N2", "N2_spa_burst", "synthetic:n2", i+1000, -1)
		users := 1 + i%8
		packets := 18 + (i%5)*3
		prof, auth := benignProfileSelectors(i + 11)
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 1000) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+11, 0, 0, func(u, k int, headers, payload string) []byte {
				return rawGET("shop.example.com", assets[(i+k)%len(assets)], headers)
			})
		}
		for k := 0; k < packets; k++ {
			u := k % users
			route := assets[(i+k)%len(assets)]
			headers := clientHeaders(prof, r.groupID, u, auth)
			if strings.HasSuffix(route, ".js") || strings.HasSuffix(route, ".css") {
				headers += "Accept: */*\r\nReferer: https://shop.example.com/\r\n"
			}
			status, lat := benignStatus(r.groupID, uint64(i*47+k))
			if !r.requestOnly && status == 200 && (strings.HasPrefix(route, "/static/") || strings.HasPrefix(route, "/assets/")) && k%3 == 0 {
				status = 304
			}
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 40 + float64(k)*140 + float64(int(hashU(r.groupID+uint64(k)*53)*90)), ClientIP: ip4(203, 0, 113, 60+u%8).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET("shop.example.com", route, headers))})
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// N2-2 corporate NAT with distinct per-packet payloads.
	for i := 0; i < 28; i++ {
		r := g.startScenario("N2", "N2_corporate_nat", "synthetic:n2", i+1100, -1)
		docs := g.docsPools[poolForSplit(r.split)]
		if len(docs) == 0 {
			docs = []string{"Operations review and deployment checklist for engineering teams."}
		}
		users := 8 + i%12
		prof, auth := benignProfileSelectors(i + 17)
		if prof == 4 {
			prof = 2
		}
		auth = true
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 1100) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+13, 0, 0, func(u, k int, headers, payload string) []byte {
				if k%2 == 0 {
					return rawGET("portal.example.com", fmt.Sprintf("/api/v1/tickets?assignee=user%d&page=1", u), headers)
				}
				body := jsonBytes(map[string]any{"ticket_id": 9000 + u, "comment": payload})
				return rawPOST("portal.example.com", "/api/v1/tickets/reply", headers+"Content-Type: application/json\r\n", body)
			})
		}
		ts := 60.0
		for u := 0; u < users; u++ {
			for k := 0; k < 2; k++ {
				headers := clientHeaders(prof, r.groupID, u, auth)
				payload := docs[(i*131+u*17+k*7)%len(docs)]
				var raw []byte
				if k == 0 {
					raw = rawGET("portal.example.com", fmt.Sprintf("/api/v1/tickets?assignee=user%d&page=1", u), headers)
				} else {
					raw = rawPOST("portal.example.com", "/api/v1/tickets/reply", headers+"Content-Type: application/json\r\n",
						jsonBytes(map[string]any{"ticket_id": 9000 + u, "comment": payload}))
				}
				status, lat := benignStatus(r.groupID, uint64(i*53+u*17+k))
				status, lat = gateStatus(r.requestOnly, status, lat)
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 60+i%5).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
				ts += mixedDelayMs(r.groupID*1009 + uint64(u*2+k)*71)
			}
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// N2-3 multi-author CMS technical docs (no hardcoded E2E cookie/body clone).
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_cms_tech_docs", "synthetic:n2", i+1200, -1)
		docs := g.docsPools[poolForSplit(r.split)]
		reviewDocs := g.reviewDocsPools[poolForSplit(r.split)]
		var reviewGroup []benignReviewDoc
		useReview := i%2 == 1 && len(reviewDocs) > 0
		if useReview {
			pick := reviewDocs[(i/2)%len(reviewDocs)]
			if warmFor(i+1200) && pick.Path == "/cms/articles/save" {
				for off := 1; off < len(reviewDocs); off++ {
					cand := reviewDocs[((i/2)+off)%len(reviewDocs)]
					if cand.Path != "/cms/articles/save" {
						pick = cand
						break
					}
				}
			}
			route := pick.Path
			for _, d := range reviewDocs {
				if d.Path == route {
					reviewGroup = append(reviewGroup, d)
				}
			}
			if len(reviewGroup) == 0 {
				reviewGroup = reviewDocs
			}
		}
		prof, auth := benignProfileSelectors(i + 23)
		authors := 4 + i%9
		requests := authors * (2 + i%3)
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i + 1200) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+15, 0, 0, func(u, k int, headers, payload string) []byte {
				body := jsonBytes(map[string]any{"article_id": 60000 + k, "title": "Operations guide", "content": payload})
				return rawPOST("cms.example.com", "/cms/articles/save", headers+"Content-Type: application/json\r\n", body)
			})
		}
		for k := 0; k < requests; k++ {
			u := k % authors
			var rawReq []byte
			if useReview {
				d := reviewGroup[(i*7+k*3+u)%len(reviewGroup)]
				rawReq = d.rawRequest(r.groupID, u, 60000+k)
			} else {
				content := cmsTechnicalDoc(i*53 + k)
				if len(docs) > 0 && (i+k)%3 == 0 {
					content = docs[(i*31+k*7+u*11)%len(docs)]
				}
				body := jsonBytes(map[string]any{"article_id": 60000 + k, "title": fmt.Sprintf("Operations guide %d", k), "content": content})
				var headers string
				if i%3 == 0 {
					headers = compactBenignCookieHeaders(r.groupID, u)
				} else {
					headers = clientHeaders(prof, r.groupID, u, auth)
					if u%3 == 1 {
						headers = removeHeaderLine(headers, "Authorization")
					}
				}
				headers += "Content-Type: application/json\r\n"
				path := "/cms/articles/save"
				if k%3 == 0 {
					path += "?autosave=1"
				}
				rawReq = rawPOST("cms.example.com", path, headers, body)
			}
			status, lat := benignStatus(r.groupID, uint64(i*41+u*11+k))
			status, lat = gateStatus(r.requestOnly, status, lat)
			clientIP := ip4(203, 0, 113, 80+u%6).String()
			if i%2 == 0 {
				clientIP = ip4(203, 0, 113, 80+i%6).String()
			}
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 55 + float64(k)*240 + float64(int(hashU(r.groupID+uint64(k)*59)*120)), ClientIP: clientIP, StatusCode: status, LatencyMs: lat, RawRequest: string(rawReq)})
		}
		mask := ViewMaskAll
		if useReview {
			mask = ViewMaskRouteShape | ViewMaskCampaign
		}
		r.finish(rec, mask, false)
	}
	g.buildOpsMonitoringDSL()
}
func (g *generator) buildOpsMonitoringDSL() {
	// 1. Grafana/PromQL steady 5000ms dashboard polling.
	for i := 0; i < 18; i++ {
		r := g.startScenario("N2", "N2_ops_monitoring_dsl", "ops:grafana_promql", i+1300, -1)
		prof := 2
		if i%2 == 1 {
			prof = 0
		}
		headers := clientHeaders(prof, r.groupID, i%5, true)
		packets := 10 + i%7
		rec := SessionRecord{Label: 0, Family: 0}
		prom := g.ops.promql
		if len(prom) == 0 {
			prom = []string{`up{job="api-gateway"}`}
		}
		if warmFor(i + 1300) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+17, 0, 0, func(u, k int, hdrs, payload string) []byte {
				q := "up{job=\"api-gateway\"}"
				return rawGET("monitoring.example.com", "/api/v1/query_range?query="+url.QueryEscape(q)+"&step=15", hdrs)
			})
		}
		ts := 80.0
		for k := 0; k < packets; k++ {
			q := prom[(i*7+k*3)%len(prom)]
			path := "/api/v1/query_range?query=" + url.QueryEscape(q) + "&step=15&start=1700000000&end=1700003600"
			status, lat := benignStatus(r.groupID, uint64(i*61+k*7))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(10, 4, 0, 10+i%8).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET("monitoring.example.com", path, headers))})
			ts += 5000 * (0.998 + 0.004*hashU(r.groupID*131+uint64(k)*19))
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// 2. Vector/Filebeat/OTLP log shipper steady 1000..2000ms.
	for i := 0; i < 18; i++ {
		r := g.startScenario("N2", "N2_ops_monitoring_dsl", "ops:log_shipper", i+1350, -1)
		agent := []string{"Vector/0.38.0", "filebeat/8.13.0", "otelcol/0.98.0"}[i%3]
		headers := clientHeadersUA(0, r.groupID, i%5, true, agent) + "Content-Type: application/json\r\n"
		packets := 12 + i%7
		base := float64(1000 + (i%3)*500)
		rec := SessionRecord{Label: 0, Family: 0}
		batchPool := g.ops.logs
		if len(batchPool) == 0 {
			batchPool = []string{`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"gateway"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","severityText":"INFO","body":{"stringValue":"127.0.0.1 GET /api/v2/items HTTP/1.1 200"}}]}]}]}`}
		}
		if warmFor(i + 1350) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+19, 0, 0, func(u, k int, hdrs, payload string) []byte {
				batch := batchPool[(i+k)%len(batchPool)]
				return rawPOST("logs.example.com", "/v1/logs/ingest", hdrs+"Content-Type: application/json\r\n", []byte(batch))
			})
		}
		ts := 90.0
		for k := 0; k < packets; k++ {
			batch := batchPool[(i*5+k*3)%len(batchPool)]
			status, lat := benignStatus(r.groupID, uint64(i*67+k*11))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(10, 2, 0, 10+i%8).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawPOST("logs.example.com", "/v1/logs/ingest", headers, []byte(batch)))})
			ts += base * (0.999 + 0.002*hashU(r.groupID*137+uint64(k)*23))
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// 3. Admin saving 8..18 benign regex / Suricata / CRS / nginx / redis snippets.
	for i := 0; i < 18; i++ {
		r := g.startScenario("N2", "N2_ops_monitoring_dsl", "ops:waf_rule_config_save", i+1400, -1)
		headers := clientHeaders(2, r.groupID, i%5, true)
		packets := 8 + i%11
		rec := SessionRecord{Label: 0, Family: 0}
		rules := g.ops.rules
		if len(rules) == 0 {
			rules = []string{"nginx.conf\x00worker_processes auto; events { worker_connections 1024; }"}
		}
		if warmFor(i + 1400) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+21, 0, 0, func(u, k int, hdrs, payload string) []byte {
				path := "/api/v1/admin/rules/validate"
				if k%2 == 0 {
					path = "/api/v1/config/templates"
				}
				body := jsonBytes(map[string]any{"filename": fmt.Sprintf("template_%d.conf", k), "content": payload, "enabled": true})
				return rawPOST("admin.example.com", path, hdrs+"Content-Type: application/json\r\n", body)
			})
		}
		ts := 100.0
		for k := 0; k < packets; k++ {
			item := rules[(i*7+k*3)%len(rules)]
			parts := strings.SplitN(item, "\x00", 2)
			name, content := "nginx.conf", item
			if len(parts) == 2 {
				name, content = parts[0], parts[1]
			}
			path := "/api/v1/admin/rules/validate"
			if k%2 == 1 {
				path = "/api/v1/config/templates"
			}
			body := jsonBytes(map[string]any{"filename": name, "content": content, "enabled": true})
			status, lat := benignStatus(r.groupID, uint64(i*71+k*13))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 40+i%8).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawPOST("admin.example.com", path, headers+"Content-Type: application/json\r\n", body))})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*73)
		}
		r.finish(rec, ViewMaskAll, false)
	}
}
func (g *generator) buildTwins() {
	// Twin_Blue_Orders: same routes/IDs shape as SequentialIDOR but non-monotonic benign IDs.
	ownRevisit := []int64{84920, 19204, 84920, 55102}
	for i := 0; i < 100; i++ {
		r := g.startScenario("Twin", "Twin_Blue_Orders", "twin:idor", i, -1)
		variant := idorVariantFor(i)
		packets := 8 + (i%5)*4
		prof, auth := attackProfileSelectors(i)
		headers := clientHeaders(prof, r.groupID, i%5, auth)
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+23, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildIDORRequest(variant, int64(700000+u*97+k*13), hdrs)
			})
		}
		prev := int64(0)
		for k := 0; k < packets; k++ {
			var id int64
			if i%2 == 0 {
				id = ownRevisit[(i+k)%len(ownRevisit)] + int64(i%100)*3
			} else {
				id = 1000 + int64(hashU(r.groupID*131+uint64(k)*97)*80000)
				if id-prev >= -16 && id-prev <= 16 {
					id += 1024
				}
				prev = id
			}
			status, lat := benignStatus(r.groupID, uint64(i*37+k*13))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 60 + float64(k)*mixedDelayMs(r.groupID*1009+uint64(k)*43), ClientIP: ip4(203, 0, 113, 120+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(buildIDORRequest(variant, id, headers))})
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// Twin_Blue_Auth: normal login / corporate NAT auth flows on exact auth routes.
	passwords := []string{"Summer2026!", "P@ssw0rd123", "welcome2025", "letmein99", "Draft2024#"}
	for i := 0; i < 100; i++ {
		r := g.startScenario("Twin", "Twin_Blue_Auth", "twin:auth", i, -1)
		prof, auth := attackProfileSelectors(i)
		sharedIP := ip4(198, 51, 100, 220+i%15).String()
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+25, 0, 0, func(u, k int, hdrs, payload string) []byte {
				kind := authRouteFor(i, k)
				tok := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ3YXJtIn0.sig" + mixHex(uint64(u*17+k), 16)
				return buildAuthRequest(kind, k, fmt.Sprintf("employee%03d@example.com", u), "correct-password", tok, hdrs)
			})
		}
		stableToken := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0d2luIn0.sig" + mixHex(r.groupID*13+7, 24)
		if i%2 == 0 {
			packets := 10 + (i%6)*4
			ts := 70.0
			for k := 0; k < packets; k++ {
				kind := 0
				username := fmt.Sprintf("employee%03d@example.com", i%50)
				password := "correct-password"
				status, lat := benignStatus(r.groupID, uint64(i*41+k*11))
				if k == 0 {
					password = "typo-passw0rd"
					status, lat = 401, 24
				} else if k >= 2 {
					kind = 2 + (k-2)%3
					if kind == 3 {
						kind = 3
					} else if kind == 4 {
						kind = 4
					}
				}
				if k == 1 {
					password = passwords[i%len(passwords)]
				}
				status, lat = gateStatus(r.requestOnly, status, lat)
				headers := clientHeaders(prof, r.groupID, 0, auth)
				if k >= 1 {
					headers = removeHeaderLine(headers, "Authorization")
					headers += "Authorization: Bearer " + stableToken + "\r\n"
				}
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: sharedIP, StatusCode: status, LatencyMs: lat, RawRequest: string(buildAuthRequest(kind, k, username, password, stableToken, headers))})
				ts += mixedDelayMs(r.groupID*1009 + uint64(k)*47)
			}
		} else {
			employees := 6 + i%7
			ts := 80.0
			for u := 0; u < employees; u++ {
				tok := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJlbXBsb3llZQ" + fmt.Sprintf("%03d", u) + "In0.sig" + mixHex(r.groupID*19+uint64(u)*7, 20)
				for c := 0; c <= 3+u%3; c++ {
					kind := 0
					if c > 0 {
						kind = 2 + (c-1)%3
					}
					status, lat := benignStatus(r.groupID, uint64(i*43+u*17+c))
					status, lat = gateStatus(r.requestOnly, status, lat)
					headers := clientHeaders(prof, r.groupID, u, auth)
					if c > 0 {
						headers = removeHeaderLine(headers, "Authorization")
						headers += "Authorization: Bearer " + tok + "\r\n"
					}
					rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: sharedIP, StatusCode: status, LatencyMs: lat, RawRequest: string(buildAuthRequest(kind, c, fmt.Sprintf("employee%03d@example.com", u), passwords[(i+u)%len(passwords)], tok, headers))})
					ts += 180 + float64(int(hashU(r.groupID+uint64(u*7+c)*53)*280))
				}
			}
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// Twin_Blue_MultiRoute: legitimate 4..7 route visits on ReconScan hosts/profiles.
	for i := 0; i < 80; i++ {
		r := g.startScenario("Twin", "Twin_Blue_MultiRoute", "twin:recon", i, -1)
		prof, auth := attackProfileSelectors(i)
		host := reconHostFor(i)
		nRoutes := 4 + i%4
		packets := 16 + (i%7)*2
		rec := SessionRecord{Label: 0, Family: 0}
		routeAt := func(k int) string {
			return legitAppRoutes[(i*3+k)%nRoutes%len(legitAppRoutes)]
		}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+27, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return benignPageRequest(host, routeAt(k), payload, i*40+k, hdrs)
			})
		}
		ts := 75.0
		for k := 0; k < packets; k++ {
			route := routeAt(k)
			payload := pickSample(g.normalPools[poolForSplit(r.split)], i*61+k*11)
			status, lat := benignStatus(r.groupID, uint64(i*43+k*17))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 30+i%15).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(benignPageRequest(host, route, payload, i*40+k, clientHeaders(prof, r.groupID, i%5, auth)))})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*59)
		}
		r.finish(rec, ViewMaskAll, false)
	}
	// Twin_Blue_Polling: same API routes as AutomatedCadence & BlindProbe.
	for i := 0; i < 80; i++ {
		r := g.startScenario("Twin", "Twin_Blue_Polling", "twin:polling", i, -1)
		prof, auth := attackProfileSelectors(i)
		host := probeHostFor(i)
		rec := SessionRecord{Label: 0, Family: 0}
		coherent := i%4 == 0
		packets := 8 + i%11
		if coherent {
			packets = 10 + i%7
		}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+29, 0, 0, func(u, k int, hdrs, payload string) []byte {
				mode := probeModeFor(i, k)
				cursor := mixHex(uint64(u*31+k*7+1), 16)
				return buildCadenceRequest(host, mode, k, cursor, hdrs)
			})
		}
		ts := 80.0
		for k := 0; k < packets; k++ {
			status, lat := benignStatus(r.groupID, uint64(i*47+k*19))
			status, lat = gateStatus(r.requestOnly, status, lat)
			var raw []byte
			if coherent {
				raw = buildCadenceRequest(host, 3, k, mixHex(r.groupID*17+uint64(k), 12), clientHeaders(prof, r.groupID, i%5, auth))
				status, lat = benignStatus(r.groupID, uint64(i*47+k*19))
				status, lat = gateStatus(r.requestOnly, status, lat)
			} else {
				mode := probeModeFor(i, k)
				cursor := mixHex(r.groupID*23+uint64(k)*11, 16)
				raw = buildCadenceRequest(host, mode, k, cursor, clientHeaders(prof, r.groupID, i%5, auth))
			}
			tls := 0
			if coherent {
				tls = 2
			}
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 140+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw), TLSProfile: tls})
			if coherent {
				ts += 1100 * (0.95 + 0.10*hashU(r.groupID*131+uint64(k)*29))
			} else {
				ts += mixedDelayMs(r.groupID*1009 + uint64(k)*61)
			}
		}
		r.finish(rec, ViewMaskAll, false)
	}
}
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

var _ = sort.Strings
