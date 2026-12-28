//go:build minirehs_regions

package main

import (
	"fmt"
	"net/url"
)

func (g *generator) buildP1BlindProbe() {
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_blind_probe", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		mode := ((i % 4) + 4) % 4
		host := probeHostFor(i)
		packets := 6 + (i%7)*2
		if i%11 == 0 {
			packets = 20 + i%9
		}
		rec := SessionRecord{Label: 1, Family: 1}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+31, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildProbeRequest(host, mode, k, payload, hdrs)
			})
		}
		tier := byte('A')
		if i%4 == 3 {
			tier = 'B'
		}
		ts := 70.0
		for k := 0; k < packets; k++ {
			payload := g.underwaterForSplit(r.split, tier, i*13+k*7)
			headers := clientHeaders(prof, r.groupID, i%5, auth)
			raw := buildProbeRequest(host, mode, k, payload, headers)
			sA, lA := attackStatus(r.groupID, uint64(i*41+k))
			status, lat := gateStatus(r.requestOnly, sA, lA)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 200+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw), AttackFamily: 1})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*97)
		}
		r.finish(rec, ViewMaskActor|ViewMaskRouteShape, false)
	}
}
func (g *generator) buildP1SequentialIDOR() {
	steps := []int64{1, 1, 2, 1, 3, 1, 2, -1}
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_sequential_idor", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		variant := idorVariantFor(i)
		packets := 8 + (i%5)*4
		headers := clientHeaders(prof, r.groupID, i%5, auth)
		rec := SessionRecord{Label: 1, Family: 2}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+33, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildIDORRequest(variant, int64(900000+u*131+k*17), hdrs)
			})
		}
		id := int64(20000 + (i%17)*100)
		ts := 60.0
		for k := 0; k < packets; k++ {
			raw := buildIDORRequest(variant, id, headers)
			id += steps[k%len(steps)]
			if id < 100 {
				id = 100 + int64(k)
			}
			status, lat := 200, float64(15+int(hashU(r.groupID+uint64(k)*17)*14))
			if hashU(r.groupID*131+uint64(k)*19) >= 0.65 {
				if k%2 == 0 {
					status = 403
				} else {
					status = 404
				}
				lat = 18 + float64(int(hashU(r.groupID+uint64(k+3))*10))
			}
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 40+i%12).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw), AttackFamily: 2})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*103)
		}
		r.finish(rec, ViewMaskActor, true)
	}
}
func (g *generator) buildP1CredentialStuffing() {
	passwords := []string{"Summer2026!", "P@ssw0rd123", "welcome2025", "letmein99", "admin1234", "qwerty2026", "Draft2024#", "S3curePass!"}
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_credential_stuffing", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		sharedIP := ip4(198, 51, 100, 220+i%15).String()
		packets := 10 + (i%6)*4
		if i%5 == 0 {
			packets += 2
		}
		rec := SessionRecord{Label: 1, Family: 3}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+35, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildAuthRequest(authRouteFor(i, k), k, fmt.Sprintf("employee%03d@example.com", u), "correct-password", "stable-token-"+mixHex(uint64(u*13+k), 16), hdrs)
			})
		}
		fixedKind := i % 5
		tokenMode := i%2 == 1
		if i%4 != 3 && fixedKind == 4 {
			tokenMode = true
			if packets < 16 {
				packets = 16 + (i%3)*2
			}
		}
		ts := 70.0
		for k := 0; k < packets; k++ {
			kind := authRouteFor(i, k)
			if i%4 != 3 {
				kind = fixedKind
			}
			username := fmt.Sprintf("user%04d@example.com", (i*53+k*7)%9000)
			password := passwords[(i+k)%len(passwords)]
			token := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%04dIn0.sig%s",
				(i*37+k*11)%9000, mixHex(r.groupID*0x9e3779b97f4a7c15+uint64(k)*0xbf58476d1ce4e5b9, 24))
			headers := clientHeaders(prof, r.groupID, i%5, auth)
			if !tokenMode {
				headers = removeHeaderLine(headers, "Cookie")
				headers = removeHeaderLine(headers, "Authorization")
			} else {
				headers = removeHeaderLine(headers, "Cookie")
				headers = removeHeaderLine(headers, "Authorization")
				headers += "Authorization: Bearer " + token + "\r\n"
				headers += "Cookie: connect.sid=s%3Arot-" + mixHex(r.groupID+uint64(k)*29, 18) + "\r\n"
			}
			var raw []byte
			if i%4 != 3 && fixedKind == 4 {
				filter := ""
				if (i/5)%2 == 1 {
					filter = g.underwaterForSplit(r.split, byte('A'+k%3), i*17+k*5)
				}
				raw = buildAuthTokenCheckGet(i/5, k, filter, headers)
			} else {
				raw = buildAuthRequest(kind, k, username, password, token, headers)
			}
			var status int
			var lat float64
			u := hashU(r.groupID*197 + uint64(i*31+k)*17)
			switch {
			case u < 0.10:
				status, lat = 200, 20+float64(int(hashU(uint64(k)+7)*10))
			case u < 0.58:
				status, lat = 401, 18+float64(int(hashU(uint64(k)+2)*9))
			case u < 0.80:
				status, lat = 403, 17+float64(int(hashU(uint64(k)+4)*8))
			default:
				status, lat = 429, 19+float64(int(hashU(uint64(k)+6)*11))
			}
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: sharedIP, StatusCode: status, LatencyMs: lat, RawRequest: string(raw), AttackFamily: 3})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*107)
		}
		r.finish(rec, ViewMaskActor, true)
	}
}
func (g *generator) buildP1ReconScan() {
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_recon_scan", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		host := reconHostFor(i)
		packets := 12 + (i%7)*4
		pure := i%20 < 13
		pool := g.reconPools[poolForSplit(r.split)]
		var paths []string
		if pure {
			paths = pool.pure
		} else {
			paths = pool.sensitive
		}
		if len(paths) == 0 {
			if pure {
				paths = []string{"/api/internal/v2/tenants", "/admin/audit", "/actuator/metrics", "/swagger.json", "/graphql", "/v1/debug/config", "/internal/health", "/api/v2/export"}
			} else {
				paths = baseSensitivePaths()
			}
		}
		chosen := make([]string, 0, packets)
		seen := make(map[string]bool)
		for k := 0; len(chosen) < packets && k < len(paths)*4; k++ {
			p := paths[(i*19+k)%len(paths)]
			if !seen[p] {
				seen[p] = true
				chosen = append(chosen, p)
			}
		}
		if len(chosen) == 0 {
			chosen = append(chosen, "/api/v1/status")
		}
		rec := SessionRecord{Label: 1, Family: 4}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+37, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildReconRequest(host, chosen[k%len(chosen)], hdrs)
			})
		}
		statuses := []int{404, 404, 403, 404, 200, 404, 302, 500, 403, 404}
		headers := clientHeaders(prof, r.groupID, i%5, auth)
		ts := 45.0
		for k := 0; k < packets; k++ {
			path := chosen[k%len(chosen)]
			status, lat := statuses[(i+k)%len(statuses)], float64(8+int(hashU(r.groupID+uint64(k)*23)*16))
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 30+i%15).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(buildReconRequest(host, path, headers)), AttackFamily: 4})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*109)
		}
		r.finish(rec, ViewMaskActor, pure)
	}
}
func (g *generator) buildP1DistributedCampaign() {
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_distributed_campaign", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		mode := ((i % 4) + 4) % 4
		host := "edge.example.com"
		actors := 10 + i%27
		rec := SessionRecord{Label: 1, Family: 5}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+39, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildProbeRequest(host, mode, k, payload, hdrs)
			})
		}
		ts := 50.0
		seq := 0
		for act := 0; act < actors; act++ {
			n := 1 + (act+i)%3
			ip := ip4(10, 2+(i%200), (act/250)%250, 1+act%250).String()
			headers := clientHeaders(prof, r.groupID, act, auth)
			for k := 0; k < n; k++ {
				probe := g.pickCampaignUnderwater(r.split, mode, i, seq, i%5 != 0)
				raw := buildProbeRequest(host, mode, seq, probe, headers)
				sA, lA := attackStatus(r.groupID, uint64(i*59+seq*17))
				status, lat := gateStatus(r.requestOnly, sA, lA)
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip, StatusCode: status, LatencyMs: lat, RawRequest: string(raw), AttackFamily: 5})
				ts += mixedDelayMs(r.groupID*1009 + uint64(seq)*113)
				seq++
			}
		}
		r.finish(rec, ViewMaskRouteShape|ViewMaskCampaign, false)
	}
}
func (g *generator) buildP1AutomatedCadence() {
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_automated_cadence", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		variant := ((i % 3) + 3) % 3 // 0 fixed low-CV, 1 ±10% jitter beacon, 2 autonomous scraper
		packets := 10 + (i%6)*2
		host := probeHostFor(i)
		mode := i % 4
		rec := SessionRecord{Label: 1, Family: 6}
		rawFor := func(k int, hdrs string) []byte {
			cursor := mixHex(r.groupID*37+uint64(k)*17, 18)
			if variant == 2 {
				return rawGET(host, fmt.Sprintf("/api/v2/items/%d?cursor=%s", 10000+((i*997+k*7919)%85000), cursor), hdrs)
			}
			return buildCadenceRequest(host, mode, k, cursor, hdrs)
		}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+41, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return rawFor(k, hdrs)
			})
		}
		headers := clientHeaders(prof, r.groupID, i%5, auth)
		ts := 80.0
		for k := 0; k < packets; k++ {
			sA, lA := attackStatus(r.groupID, uint64(i*61+k*13))
			status, lat := gateStatus(r.requestOnly, sA, lA)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 70+i%12).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawFor(k, headers)), AttackFamily: 6, TLSProfile: 1})
			switch variant {
			case 0:
				base := float64(800 + (i%5)*300)
				ts += base * (0.995 + 0.01*hashU(r.groupID*131+uint64(k)*19))
			case 1:
				base := float64(1500 + (i%5)*600)
				ts += base * (0.90 + 0.20*hashU(r.groupID*131+uint64(k)*23))
			default:
				ts += 900 + hashU(r.groupID*131+uint64(k)*29)*5600
			}
		}
		r.finish(rec, ViewMaskActor, true)
	}
}
func (g *generator) buildP1RareOutlierDiluted() {
	for i := 0; i < 100; i++ {
		r := g.startScenario("P1", "P1_rare_outlier_diluted", "synthetic:p1", i, -1)
		prof, auth := attackProfileSelectors(i)
		host := "portal.example.com"
		rec := SessionRecord{Label: 1, Family: 7}
		users := 4 + i%7
		warmPkts := 60 + (i%5)*15
		rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+43, users, warmPkts, func(u, k int, hdrs, payload string) []byte {
			return rawGET(host, "/api/v1/search?q="+url.QueryEscape(payload)+"&page=1", hdrs)
		})
		packets := 2 + i%5
		headers := clientHeaders(prof, r.groupID, i%5, auth)
		ts := 70.0
		for k := 0; k < packets; k++ {
			probe := g.pickStrongUnderwater(r.split, i*11+k*3)
			sA, lA := attackStatus(r.groupID, uint64(i*73+k*17))
			status, lat := gateStatus(r.requestOnly, sA, lA)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 90+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET(host, "/api/v1/search?q="+url.QueryEscape(probe)+"&page=1", headers)), AttackFamily: 7})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*127)
		}
		r.finish(rec, ViewMaskActor|ViewMaskRouteShape, false)
	}
}
func (g *generator) buildP2Diluted() {
	multipliers := []int{5, 5, 6, 6, 8, 8, 10, 10, 12, 12, 16, 16, 20, 20, 40, 80, 100}
	for i := 0; i < 240; i++ {
		r := g.startScenario("P2", "P2_diluted", "synthetic:p2", i, -1)
		prof, auth := attackProfileSelectors(i + 1101)
		mult := multipliers[(i*13+7)%len(multipliers)]
		nAttacks := 1 + i%4
		if mult > 12 {
			nAttacks = 1 + i%2
		}
		if mult >= 80 {
			nAttacks = 1
		}
		nNormal := mult * nAttacks
		if nNormal < 5 {
			nNormal = 5
		}
		mode := i % 4
		rec := SessionRecord{Label: 1, Family: 7}
		host := "portal.example.com"
		headers := clientHeaders(prof, r.groupID, i%5, auth)
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(r.split, r.groupID, r.groupID*7+47, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return rawGET(host, "/api/v1/search?q="+url.QueryEscape(payload)+"&page=1", hdrs)
			})
		}
		normalPayload := func(k int) string {
			return pickSample(g.normalPools[poolForSplit(r.split)], i*73+k*17+i%11)
		}
		attackPayload := func(k int) string {
			return g.pickStrongUnderwater(r.split, i*19+k*7)
		}
		ts := 65.0
		emitNormal := func(k int) {
			sB, lB := benignStatus(r.groupID, uint64(i*79+k*13))
			status, lat := gateStatus(r.requestOnly, sB, lB)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 130+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET(host, "/api/v1/search?q="+url.QueryEscape(normalPayload(k))+"&page=1", headers)), AttackFamily: 0})
			ts += mixedDelayMs(r.groupID*1009 + uint64(len(rec.Packets))*137)
		}
		emitAttack := func(k int) {
			sA, lA := attackStatus(r.groupID, uint64(i*83+k*17))
			status, lat := gateStatus(r.requestOnly, sA, lA)
			probe := attackPayload(k)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 130+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET(host, "/api/v1/search?q="+url.QueryEscape(probe)+"&page=1", headers)), AttackFamily: 7})
			ts += mixedDelayMs(r.groupID*1009 + uint64(len(rec.Packets))*139)
		}
		switch mode {
		case 0:
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
			}
		case 1:
			half := nNormal / 2
			for k := 0; k < half; k++ {
				emitNormal(k)
			}
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
			for k := half; k < nNormal; k++ {
				emitNormal(k)
			}
		case 2:
			step := nNormal / (nAttacks + 1)
			if step < 1 {
				step = 1
			}
			next := 0
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
				if next < nAttacks && ((k+1)%step == 0 || k == nNormal-1) {
					emitAttack(next)
					next++
				}
			}
			for next < nAttacks {
				emitAttack(next)
				next++
			}
		default:
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
			}
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
		}
		r.finish(rec, ViewMaskActor|ViewMaskRouteShape, false)
	}
}

// cfCredHitIndex returns the single deterministic successful auth attempt for
// a stealth credential-stuffing session, or -1 when every attempt is rejected.
func cfCredHitIndex(groupID uint64, i, packets int) int {
	if packets <= 0 || hashU(groupID*211+uint64(i*37)+9) >= 0.5 {
		return -1
	}
	hit := int(hashU(groupID*197+uint64(i*31)+5) * float64(packets))
	if hit >= packets {
		hit = packets - 1
	}
	return hit
}

func (g *generator) buildCFAttacks() {
	for i := 0; i < 10; i++ {
		r := g.startScenarioEx("CFOOD", "CF_stealth_blind_probe", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 1}
		host := "api.acme-cloud.io"
		mode := i % 4
		packets := 6 + i%5
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+53, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildProbeRequest(host, mode, k, payload, hdrs)
			})
		}
		ts := 80.0
		for k := 0; k < packets; k++ {
			probe := g.underwaterForSplit(2, byte('A'+k%2), i*13+k*7)
			headers := cfStealthHeaders(r.groupID, i%5)
			status, lat := gateStatus(r.requestOnly, 200, 17.0)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 200+i%20).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(buildProbeRequest(host, mode, k, probe, headers)), AttackFamily: 1, TLSProfile: 2})
			ts += humanDelayMs(r.groupID*1009 + uint64(k)*167)
		}
		r.finish(rec, ViewMaskActor|ViewMaskRouteShape, false)
	}
	for i := 0; i < 10; i++ {
		r := g.startScenarioEx("CFOOD", "CF_stealth_sequential_idor", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 2}
		variant := idorVariantFor(i)
		packets := 10 + i%6
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+55, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildIDORRequest(variant, int64(900000+u*97+k*13), hdrs)
			})
		}
		id := int64(80000 + i*37)
		steps := []int64{1, 1, 2, 1, 3, 1, 2, 1}
		ts := 80.0
		for k := 0; k < packets; k++ {
			headers := cfStealthHeaders(r.groupID, i%5)
			status, lat := gateStatus(r.requestOnly, 200, 18.0)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 40+i%12).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(buildIDORRequest(variant, id, headers)), AttackFamily: 2, TLSProfile: 2})
			id += steps[(k+i)%len(steps)]
			ts += humanDelayMs(r.groupID*1009 + uint64(k)*173)
		}
		r.finish(rec, ViewMaskActor, true)
	}
	for i := 0; i < 10; i++ {
		r := g.startScenarioEx("CFOOD", "CF_stealth_credential_stuffing", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 3}
		packets := 12 + i%8
		sharedIP := ip4(198, 51, 100, 180+i%15).String()
		targetAuthKind := authRouteFor(i, 0)
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+57, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildAuthRequest(targetAuthKind, k, fmt.Sprintf("employee%03d@example.com", u), "correct-password", "stable-"+mixHex(uint64(u*13+k), 16), hdrs)
			})
		}
		ts := 80.0
		for k := 0; k < packets; k++ {
			token := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%04dIn0.sig%s", (i*31+k)%5000, mixHex(r.groupID*0x9e3779b97f4a7c15+uint64(k)*0x94d049bb133111eb, 30))
			headers := cfStealthHeaders(r.groupID, (i+k)%5)
			headers = removeHeaderLine(headers, "Authorization")
			headers = removeHeaderLine(headers, "Cookie")
			headers += "Authorization: Bearer " + token + "\r\n"
			headers += "Cookie: connect.sid=s%3A" + mixHex(r.groupID+uint64(k)*7, 28) + "; gy_session=" + mixHex(r.groupID*3+uint64(k)*11, 24) + "\r\n"
			raw := buildAuthRequest(targetAuthKind, k, fmt.Sprintf("user%04d@example.com", (i*53+k*7)%9000), "P@ssw0rd123", token, headers)
			var status int
			var lat float64
			if k == cfCredHitIndex(r.groupID, i, packets) {
				status, lat = 200, 20+float64(int(hashU(uint64(k)+7)*10))
			} else {
				u := hashU(r.groupID*197 + uint64(i*31+k)*17)
				switch {
				case u < 0.15:
					status, lat = 403, 17+float64(int(hashU(uint64(k)+4)*8))
				case u < 0.45:
					status, lat = 429, 19+float64(int(hashU(uint64(k)+6)*11))
				default:
					status, lat = 401, 18+float64(int(hashU(uint64(k)+2)*9))
				}
			}
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: sharedIP, StatusCode: status, LatencyMs: lat, RawRequest: string(raw), AttackFamily: 3, TLSProfile: 2})
			ts += humanDelayMs(r.groupID*1009 + uint64(k)*179)
		}
		r.finish(rec, ViewMaskActor, true)
	}
	for i := 0; i < 10; i++ {
		r := g.startScenarioEx("CFOOD", "CF_recon_scan_pure", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 4}
		paths := g.reconPools[2].pure
		if len(paths) == 0 {
			paths = []string{"/api/internal/v2/tenants", "/admin/audit", "/actuator/metrics", "/swagger.json", "/graphql", "/v1/debug/config", "/internal/health", "/api/v2/export"}
		}
		packets := 20 + i%8
		chosen := make([]string, 0, packets)
		seen := make(map[string]bool)
		for k := 0; len(chosen) < packets && k < len(paths)*5; k++ {
			p := paths[(i*23+k)%len(paths)]
			if !seen[p] {
				seen[p] = true
				chosen = append(chosen, p)
			}
		}
		if len(chosen) == 0 {
			chosen = []string{"/api/v2/export"}
		}
		host := "target.acme-cloud.io"
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+59, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildReconRequest(host, chosen[k%len(chosen)], hdrs)
			})
		}
		ts := 75.0
		for k := 0; k < packets; k++ {
			headers := cfStealthHeaders(r.groupID, i%5)
			status, lat := gateStatus(r.requestOnly, 200, 16.0)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 30+i%15).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(buildReconRequest(host, chosen[k%len(chosen)], headers)), AttackFamily: 4, TLSProfile: 2})
			ts += humanDelayMs(r.groupID*1009 + uint64(k)*181)
		}
		r.finish(rec, ViewMaskActor, true)
	}
	for i := 0; i < 8; i++ {
		r := g.startScenarioEx("CFOOD", "CF_stealth_distributed_campaign", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 5}
		host := "edge.finops-edge.net"
		mode := i % 4
		actors := 16 + i%8
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+61, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return buildProbeRequest(host, mode, k, payload, hdrs)
			})
		}
		ts := 70.0
		for act := 0; act < actors; act++ {
			probe := g.pickCampaignUnderwater(2, mode, i, act, i%4 != 0)
			headers := cfStealthHeaders(r.groupID+uint64(act)*19, (i+act)%5)
			status, lat := gateStatus(r.requestOnly, 200, 17.0)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(10, 2+(i%200), (act/250)%250, 1+act%250).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(buildProbeRequest(host, mode, act, probe, headers)), AttackFamily: 5, TLSProfile: 2})
			ts += humanDelayMs(r.groupID*1009 + uint64(act)*191)
		}
		r.finish(rec, ViewMaskRouteShape|ViewMaskCampaign, false)
	}
	for i := 0; i < 10; i++ {
		r := g.startScenarioEx("CFOOD", "CF_stealth_automated_cadence", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 6}
		packets := 10 + i%5
		host := "agent.acme-cloud.io"
		variant := i % 3
		mode := i % 4
		headers := cfStealthHeaders(r.groupID, i%5)
		rawFor := func(k int, hdrs string) []byte {
			cursor := mixHex(r.groupID*41+uint64(k)*23, 18)
			if variant == 2 {
				return rawGET(host, fmt.Sprintf("/api/v2/items/%d?cursor=%s", 10000+((i*997+k*7919)%85000), cursor), hdrs)
			}
			return buildCadenceRequest(host, mode, k, cursor, hdrs)
		}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+63, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return rawFor(k, hdrs)
			})
		}
		ts := 80.0
		for k := 0; k < packets; k++ {
			status, lat := gateStatus(r.requestOnly, 200, 16.0)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(198, 51, 100, 70+i%12).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawFor(k, headers)), AttackFamily: 6, TLSProfile: 1})
			if variant == 1 {
				ts += 2000 * (0.90 + 0.20*hashU(r.groupID*131+uint64(k)*23))
			} else if variant == 2 {
				ts += 900 + hashU(r.groupID*131+uint64(k)*29)*5600
			} else {
				ts += 1500 * (0.995 + 0.01*hashU(r.groupID*131+uint64(k)*19))
			}
		}
		r.finish(rec, ViewMaskActor, true)
	}
	for i := 0; i < 8; i++ {
		r := g.startScenarioEx("CFOOD", "CF_stealth_rare_outlier", "synthetic:cf_stealth", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 1, Family: 7}
		host := "portal.acme-cloud.io"
		normal := g.normalPools[2]
		rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+65, 4+i%5, 60+i%20, func(u, k int, hdrs, payload string) []byte {
			return rawGET(host, "/api/v1/search?q="+url.QueryEscape(payload)+"&page=1", hdrs)
		})
		headers := cfStealthHeaders(r.groupID, i%5)
		ts := 70.0
		for k := 0; k < 80; k++ {
			payload := pickSample(normal, i*101+k*7)
			status, lat := gateStatus(r.requestOnly, 200, 16.0)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 20+k%4).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET(host, "/api/v1/search?q="+url.QueryEscape(payload)+"&page=1", headers)), AttackFamily: 0, TLSProfile: 2})
			ts += humanDelayMs(r.groupID*1009 + uint64(k)*193)
		}
		probe := g.pickStrongUnderwater(2, i*13+7)
		status, lat := gateStatus(r.requestOnly, 200, 16.0)
		rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 20+80%4).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawGET(host, "/api/v1/search?q="+url.QueryEscape(probe)+"&page=1", headers)), AttackFamily: 7, TLSProfile: 2})
		r.finish(rec, ViewMaskActor|ViewMaskRouteShape, false)
	}
}
