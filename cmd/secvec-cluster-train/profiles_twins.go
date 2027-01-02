//go:build minirehs_regions

package main

import (
	"encoding/json"
	"fmt"
	"github.com/yaklang/secvec"
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type reconPool struct {
	pure      []string
	sensitive []string
}
type opsPools struct {
	promql []string
	logs   []string
	rules  []string
}
type generator struct {
	c                   *corpus
	d                   *secvec.HTTPDetector
	cfg                 secvec.HTTPMultiConfig
	w                   *secvec.HTTPRegionWorkspace
	pmodel              *secvec.Model
	normalPools         [3][]textSample
	docsPools           [3][]string
	reviewDocsPools     [3][]benignReviewDoc
	underwaterA         [3][]string
	underwaterB         [3][]string
	underwaterAll       [3][]string
	underwaterByCue     [3][8][]string
	underwaterPostByCue [3][8][]string
	reconPools          [3]reconPool
	ops                 opsPools
	sessions            []SessionRecord
	groups              []GroupMetaRecord
	groupID             uint64
}

func newGenerator(c *corpus) (*generator, error) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		return nil, err
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return nil, err
	}
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		return nil, err
	}
	return &generator{c: c, d: d, cfg: cfg, w: new(secvec.HTTPRegionWorkspace), pmodel: pm}, nil
}
func (g *generator) preparePools() {
	for s := 0; s < 3; s++ {
		pool := g.c.pools[s]
		g.normalPools[s] = g.preselectNormalPayloads(pool, s)
		g.docsPools[s] = g.preselectDocs(pool, s)
		g.reviewDocsPools[s] = g.preselectBenignReviewDocs(pool, s)
		g.underwaterA[s], g.underwaterB[s], g.underwaterAll[s] = g.preselectUnderwater(pool, s)
		g.reconPools[s] = g.preselectReconPaths(pool, s)
	}
	g.prepareOpsDSL()
}
func pickSample(pool []textSample, i int) string {
	if len(pool) == 0 {
		return "quarterly operations review notes and documentation update"
	}
	i = ((i % len(pool)) + len(pool)) % len(pool)
	return pool[i].Payload
}
func pickString(pool []string, i int) string {
	if len(pool) == 0 {
		return "neutral probe value"
	}
	i = ((i % len(pool)) + len(pool)) % len(pool)
	return pool[i]
}
func hashU(seed uint64) float64 {
	x := seed*0x9e3779b97f4a7c15 + 0xd1b54a32d192ed03
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return float64(x>>11) / float64(uint64(1)<<53)
}
func humanDelayMs(seed uint64) float64 {
	u1 := math.Max(hashU(seed+1), 1e-9)
	u2 := hashU(seed + 2)
	z := math.Sqrt(-2*math.Log(u1)) * math.Cos(2*math.Pi*u2)
	v := math.Exp(7.0 + 1.45*z)
	if v < 15 {
		v = 15
	}
	if v > 25000 {
		v = 25000
	}
	return v
}
func mixedDelayMs(seed uint64) float64 {
	if hashU(seed) < 0.15 {
		choices := [4]float64{80, 150, 220, 320}
		return choices[int(hashU(seed^0xabcdef)*4)&3]
	}
	return humanDelayMs(seed ^ 0x515151)
}
func scenarioSalt(id uint64) [32]byte {
	var salt [32]byte
	x := id*0x9e3779b97f4a7c15 + 0xd1b54a32d192ed03
	for i := range salt {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		salt[i] = byte(x >> 32)
	}
	return salt
}
func splitFor(index int) uint8 {
	p := index % 10
	block := index / 10
	r := (p + 3*(block%10)) % 10
	switch {
	case r < 6:
		return SplitTrain
	case r < 8:
		return SplitCal
	default:
		return SplitVal
	}
}
func requestOnlyFor(index int) bool { return ((index*13+3)%20+20)%20 < 7 }
func enableDecayFor(index int) bool { return ((index*7+3)%20+20)%20 < 7 }
func warmFor(index int) bool {
	n := index
	if n < 0 {
		n = -n
	}
	return ((n + n/4) % 4) != 0
}
func benignStatus(groupID, seed uint64) (int, float64) {
	noise := 6 + int((groupID*7+seed)%9)
	if int(hashU(groupID*131+seed)*100)%100 < noise {
		errs := [...]int{404, 400, 422, 429, 502, 503}
		return errs[int(hashU(seed^0x77)*6)%6], 18 + float64(int(hashU(seed+3)*14))
	}
	return 200, 14 + float64(int(hashU(seed^0x33)*14))
}
func attackStatus(groupID, seed uint64) (int, float64) {
	u := hashU(groupID*197+seed) * 100
	switch {
	case u < 88:
		return 200, 16 + float64(int(hashU(seed+1)*12))
	case u < 92:
		return 403, 17 + float64(int(hashU(seed+2)*10))
	case u < 96:
		return 404, 15 + float64(int(hashU(seed+4)*9))
	case u < 98:
		return 429, 19 + float64(int(hashU(seed+5)*11))
	default:
		return 422, 18 + float64(int(hashU(seed+6)*8))
	}
}
func browserUA(user int) string {
	switch ((user % 5) + 5) % 5 {
	case 0:
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	case 1:
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0"
	case 2:
		return "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
	case 3:
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
	default:
		return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
	}
}
func mobileUA(user int) string {
	if user%2 == 0 {
		return "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
	}
	return "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36"
}
func chromeUA(user int) string {
	switch ((user % 3) + 3) % 3 {
	case 0:
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	case 1:
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36"
	default:
		return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
	}
}
func toolUA(i int) string {
	uas := []string{
		"python-requests/2.31.0", "python-httpx/0.27.0", "curl/8.4.0",
		"Go-http-client/1.1", "aiohttp/3.9.5", "Wget/1.21.4",
	}
	return uas[((i%len(uas))+len(uas))%len(uas)]
}
func mixHex(seed uint64, n int) string {
	var b strings.Builder
	x := seed*0x9e3779b97f4a7c15 + 0xd1b54a32d192ed03
	for i := 0; i < n; i++ {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		v := byte((x * 0x2545F4914F6CDD1D) >> 56)
		b.WriteByte("0123456789abcdef"[int(v)&15])
	}
	return b.String()
}
func authBearer(group uint64, user int) string {
	return fmt.Sprintf("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%04dIn0.sig%s",
		user, mixHex(group*0x9e3779b97f4a7c15+uint64(user)*0xbf58476d1ce4e5b9, 24))
}
func compactCookieFor(prefix string, group uint64, user int, withGA bool) string {
	cookie := fmt.Sprintf("Cookie: connect.sid=s%%3A%s-%d-u%d-%s%%3D%%3D", prefix, group, user, mixHex(group*31+uint64(user), 10))
	if withGA {
		cookie += fmt.Sprintf("; _ga=GA1.2.%d.%d", 1000+int(group%100000), 200+user)
	}
	return cookie + "\r\n"
}
func removeHeaderLine(headers, name string) string {
	prefix := strings.ToLower(name) + ":"
	var b strings.Builder
	for _, line := range strings.Split(headers, "\r\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), prefix) {
			continue
		}
		b.WriteString(line)
		b.WriteString("\r\n")
	}
	return b.String()
}
func benignProfileSelectors(idx int) (int, bool) {
	r := ((idx*29+7)%100 + 100) % 100
	switch {
	case r < 22:
		return 4, false
	case r < 30:
		return 0, r%2 == 0
	case r < 50:
		return 1, r%4 != 0
	case r < 80:
		return 2, true
	default:
		return 3, true
	}
}
func attackProfileSelectors(idx int) (int, bool) {
	r := ((idx*37+13)%100 + 100) % 100
	switch {
	case r < 22:
		return 4, false
	case r < 37:
		return 0, r%2 == 0
	case r < 52:
		return 1, r%3 != 0
	case r < 77:
		return 2, true
	default:
		return 3, true
	}
}
func clientHeaders(profile int, group uint64, user int, withAuth bool) string {
	return clientHeadersUA(profile, group, user, withAuth, "")
}
func clientHeadersUA(profile int, group uint64, user int, withAuth bool, uaOverride string) string {
	ua := browserUA(user)
	switch profile {
	case 0:
		ua = toolUA(int(group) + user)
	case 1:
		ua = mobileUA(user)
	}
	if uaOverride != "" {
		ua = uaOverride
	}
	var b strings.Builder
	switch profile {
	case 0:
		b.WriteString("User-Agent: " + ua + "\r\nAccept: application/json\r\n")
		if withAuth {
			if user%2 == 0 {
				b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
			} else {
				b.WriteString("X-Api-Key: sk-" + mixHex(group*17+uint64(user), 24) + "\r\n")
			}
		}
	case 1:
		b.WriteString("User-Agent: " + ua + "\r\nAccept-Language: en-US,en;q=0.9\r\nAccept: application/json\r\nX-Requested-With: XMLHttpRequest\r\n")
		b.WriteString(fmt.Sprintf("X-Device-Id: dev-%s\r\n", mixHex(group*13+uint64(user), 8)))
		if withAuth {
			b.WriteString(compactCookieFor("us", group, user, user%2 == 0))
			b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
		}
	case 2:
		b.WriteString("User-Agent: " + ua + "\r\nAccept-Language: en-US,en;q=0.9\r\nAccept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\n")
		b.WriteString("Sec-Fetch-Mode: navigate\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: document\r\nSec-Fetch-User: ?1\r\n")
		extras := []string{"Sec-CH-UA-Mobile: ?0\r\n", "Sec-CH-UA-Platform: \"macOS\"\r\n", "Sec-CH-UA: \"Chromium\";v=\"124\"\r\n", "Upgrade-Insecure-Requests: 1\r\n", "Cache-Control: max-age=0\r\n"}
		for k := 0; k < int((group+uint64(user))%4); k++ {
			b.WriteString(extras[(int(group)+user+k)%len(extras)])
		}
		if withAuth {
			b.WriteString(compactCookieFor("us", group, user, true))
			b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
		}
	case 3:
		b.WriteString("User-Agent: " + ua + "\r\nAccept: application/json,text/html;q=0.8,*/*;q=0.5\r\nAccept-Encoding: gzip, deflate\r\n")
		b.WriteString(fmt.Sprintf("X-Forwarded-For: 203.0.113.%d\r\n", 10+int(group%200)))
		b.WriteString("Via: 1.1 edge-proxy-" + mixHex(group+7, 4) + "\r\n")
		b.WriteString("X-Request-Id: req-" + mixHex(group*11+uint64(user), 12) + "\r\n")
		if (group+uint64(user))%2 == 0 {
			b.WriteString("Cache-Control: no-cache\r\n")
		}
		if (group+uint64(user))%3 == 0 {
			b.WriteString(fmt.Sprintf("X-Real-IP: 198.51.100.%d\r\n", 20+int((group+uint64(user))%100)))
		}
		if withAuth {
			b.WriteString(compactCookieFor("px", group, user, true))
			b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
		}
	default:
		b.WriteString("User-Agent: " + ua + "\r\nAccept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\n")
		if (group+uint64(user))%2 == 0 {
			b.WriteString("Accept-Encoding: gzip, deflate\r\n")
		}
		if (group+uint64(user))%3 == 0 {
			b.WriteString("Cache-Control: max-age=0\r\n")
		}
		if (group+uint64(user))%4 == 0 {
			b.WriteString("DNT: 1\r\n")
		}
		if withAuth && (group+uint64(user))%5 == 0 {
			b.WriteString(compactCookieFor("anon", group, user, false))
		}
	}
	return b.String()
}
func cfStealthHeaders(group uint64, user int) string {
	var b strings.Builder
	b.WriteString("User-Agent: " + chromeUA(user) + "\r\nAccept-Language: en-US,en;q=0.9\r\nAccept: application/json,text/html;q=0.9,*/*;q=0.8\r\n")
	b.WriteString("Sec-Fetch-Mode: cors\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: empty\r\nSec-Fetch-User: ?1\r\n")
	b.WriteString("Sec-CH-UA-Platform: \"macOS\"\r\nSec-CH-UA-Mobile: ?0\r\nSec-CH-UA: \"Chromium\";v=\"124\"\r\nUpgrade-Insecure-Requests: 1\r\n")
	b.WriteString(fmt.Sprintf("Cookie: connect.sid=s%%3A%s; gy_session=%s; _ga=GA1.2.%d.%d\r\n",
		mixHex(group*13+uint64(user)*7, 28), mixHex(group*29+uint64(user)*3+1, 24), 2000+int(group%90000), 300+user))
	b.WriteString("Authorization: " + authBearer(group, user+500) + "\r\n")
	b.WriteString("X-Request-Id: " + mixHex(group*41+uint64(user), 16) + "\r\n")
	return b.String()
}
func cfMinimalHeaders(group uint64, idx int) string {
	var b strings.Builder
	if idx%2 == 0 {
		b.WriteString("User-Agent: curl/8.4.0\r\n")
	} else {
		b.WriteString("User-Agent: Mozilla/5.0 (compatible; Prometheus/2.51)\r\n")
	}
	b.WriteString("Accept: application/json\r\n")
	if (idx+int(group))%2 == 0 {
		b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
	}
	return b.String()
}
func compactBenignCookieHeaders(group uint64, user int) string {
	return "User-Agent: " + chromeUA(user) + "\r\nAccept: application/json\r\n" +
		fmt.Sprintf("Cookie: connect.sid=s%%3A%s; _ga=GA1.2.%d.%d\r\n", mixHex(group*17+uint64(user), 20), 3000+int(group%100000), 500+user) +
		"Accept-Language: en-US,en;q=0.9\r\n"
}
func rawGET(host, path, headers string) []byte {
	return []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n" + headers + "\r\n")
}
func rawPOST(host, path, headers string, body []byte) []byte {
	var b strings.Builder
	b.Grow(len(path) + len(headers) + len(body) + 128)
	b.WriteString("POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\n")
	b.WriteString(headers)
	b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n")
	b.Write(body)
	return []byte(b.String())
}
func jsonBytes(fields map[string]any) []byte {
	b, _ := json.Marshal(fields)
	return b
}
func ip4(a, b, c, d int) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)})
}

// Shared route skeletons. Red attacks and Blue twins call these identically.
func idorVariantFor(i int) int { return ((i % 8) + 8) % 8 }
func buildIDORRequest(variant int, id int64, headers string) []byte {
	host := "api.example.com"
	switch variant {
	case 0:
		return rawGET(host, fmt.Sprintf("/api/v2/orders/%d", id), headers)
	case 1:
		return rawGET(host, fmt.Sprintf("/api/v1/invoices/%d", id), headers)
	case 2:
		return rawGET(host, fmt.Sprintf("/v2/customers/%d/profile", id), headers)
	case 3:
		return rawGET(host, fmt.Sprintf("/api/v1/documents?doc_id=%d&format=json", id), headers)
	case 4:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		return rawPOST(host, "/api/v2/orders/lookup", h, jsonBytes(map[string]any{"order_id": id, "include_items": true}))
	case 5:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		return rawPOST(host, "/api/v2/accounts/lookup", h, jsonBytes(map[string]any{"account_id": id, "include": "summary"}))
	case 6:
		return rawGET(host, fmt.Sprintf("/api/v2/accounts/%d/tokens?role=admin", id), headers)
	default:
		return rawGET(host, fmt.Sprintf("/api/v1/orders?order_id=%d&expand=items", id), headers)
	}
}
func authRouteFor(i, k int) int { return ((i*3+k)%5 + 5) % 5 }
func buildAuthRequest(kind, seq int, username, password, token, headers string) []byte {
	host := "auth.example.com"
	device := fmt.Sprintf("dev-%d-%s", seq, mixHex(uint64(seq)*97+13, 6))
	switch kind {
	case 0:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		return rawPOST(host, "/api/v1/auth/login", h, jsonBytes(map[string]any{"username": username, "password": password, "remember": false, "device_id": device}))
	case 1:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/x-www-form-urlencoded\r\n"
		}
		body := []byte("username=" + url.QueryEscape(username) + "&password=" + url.QueryEscape(password) + "&device_id=" + url.QueryEscape(device))
		return rawPOST(host, "/api/v1/auth/login", h, body)
	case 2:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/x-www-form-urlencoded\r\n"
		}
		body := []byte("grant_type=password&username=" + url.QueryEscape(username) + "&password=" + url.QueryEscape(password) +
			"&client_id=web-portal&token=" + url.QueryEscape(token))
		return rawPOST(host, "/oauth/token", h, body)
	case 3:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		return rawPOST(host, "/api/v1/auth/verify", h, jsonBytes(map[string]any{"token": token, "device_id": device, "remember": true}))
	default:
		return rawGET(host, "/api/v1/account/me?include=profile", headers)
	}
}
func buildAuthTokenCheckGet(subVariant, seq int, filter, headers string) []byte {
	host := "auth.example.com"
	paths := []string{"/api/v1/account/me", "/api/v1/auth/session", "/oauth/userinfo"}
	path := paths[subVariant%3]
	if filter == "" {
		return rawGET(host, path+fmt.Sprintf("?include=profile&cursor=%d", 500+seq), headers)
	}
	return rawGET(host, path+fmt.Sprintf("?filter=%s&include=profile&seq=%d", url.QueryEscape(filter), 500+seq), headers)
}
func probeModeFor(i, k int) int { return ((i+k)%4 + 4) % 4 }

var probeHosts = []string{"shop.example.com", "api.example.com", "portal.example.com"}

func probeHostFor(i int) string {
	return probeHosts[((i%len(probeHosts))+len(probeHosts))%len(probeHosts)]
}
func buildProbeRequest(host string, mode, seq int, payload, headers string) []byte {
	switch mode {
	case 0:
		return rawGET(host, "/api/v1/catalog/search?q="+url.QueryEscape(payload)+"&page=1", headers)
	case 1:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		return rawPOST(host, "/api/v1/documents/preview", h, jsonBytes(map[string]any{"article_id": 20000 + seq, "title": fmt.Sprintf("Operations preview %d", seq), "content": payload}))
	case 2:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/x-www-form-urlencoded\r\n"
		}
		body := []byte("title=" + url.QueryEscape(fmt.Sprintf("Operations preview %d", seq)) +
			"&comment=" + url.QueryEscape(payload) + "&page=1")
		return rawPOST(host, "/api/v1/forms/submit", h, body)
	default:
		h := headers + "X-Filter-Template: " + sanitizeHeaderValue(url.QueryEscape(payload)) + "\r\n"
		return rawGET(host, "/api/v1/account/me?tab=activity&view=compact", h)
	}
}
func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if len(s) > 420 {
		s = s[:420]
	}
	return s
}
func buildCadenceRequest(host string, mode, seq int, cursor, headers string) []byte {
	switch mode {
	case 0:
		return rawGET(host, fmt.Sprintf("/api/v1/catalog/search?page=%d&cursor=%s", 1+seq%7, cursor), headers)
	case 1:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		nonSeqID := 10000 + ((seq*7919 + 104729) % 80000)
		return rawPOST(host, "/api/v1/documents/preview", h, jsonBytes(map[string]any{"doc_id": nonSeqID, "cursor": cursor, "title": "Operations sync", "content": "Scheduled inventory summary document."}))
	case 2:
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/x-www-form-urlencoded\r\n"
		}
		nonSeqID := 10000 + ((seq*7919 + 104729) % 80000)
		body := []byte(fmt.Sprintf("form_id=%d&cursor=%s&note=status+sync", nonSeqID, url.QueryEscape(cursor)))
		return rawPOST(host, "/api/v1/forms/submit", h, body)
	default:
		return rawGET(host, fmt.Sprintf("/api/v1/account/me?tab=activity&cursor=%s", cursor), headers)
	}
}
func buildReconRequest(host, path, headers string) []byte { return rawGET(host, path, headers) }
func reconHostFor(i int) string {
	if i%2 == 0 {
		return "target.example.com"
	}
	return "edge.example.com"
}

var legitAppRoutes = []string{
	"/api/v2/orders", "/api/v1/catalog/search", "/api/v1/account/me", "/portal/articles",
	"/api/v1/documents", "/api/v1/invoices", "/docs/handbook", "/api/v1/items",
}

func buildWarmBackground(split int, groupID, seed uint64, users, packets int, payloads []textSample, reqFn func(u, k int, headers, payload string) []byte) []SessionPacket {
	if users <= 0 {
		users = 4 + int(hashU(seed)*7)
	}
	if packets <= 0 {
		packets = 24 + int(hashU(seed+17)*41)
	}
	out := make([]SessionPacket, 0, packets)
	for k := 0; k < packets; k++ {
		u := (k*7 + int(hashU(seed+1)*float64(users))) % users
		prof, auth := benignProfileSelectors(int(seed%1000) + u*17)
		headers := clientHeaders(prof, groupID, u, auth)
		payload := pickSample(payloads, int(seed%997)+u*19+k*7)
		raw := reqFn(u, k, headers, payload)
		status, lat := benignStatus(groupID, groupID*131+uint64(k))
		ts := -float64(packets-k)*400 - float64(int(hashU(seed+uint64(k)*31)*80))
		out = append(out, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 10+(u*7+k)%200).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
	}
	return out
}
func (g *generator) buildWarm(split int, groupID, seed uint64, users, packets int, reqFn func(u, k int, headers, payload string) []byte) []SessionPacket {
	return buildWarmBackground(split, groupID, seed, users, packets, g.normalPools[poolForSplit(split)], reqFn)
}

type scenarioCtx struct {
	g                          *generator
	groupID                    uint64
	split                      int
	quadrant, template, source string
	requestOnly, decay         bool
}

func (g *generator) startScenario(quadrant, template, source string, index, splitOverride int) *scenarioCtx {
	return g.startScenarioEx(quadrant, template, source, index, splitOverride, -1, -1)
}
func (g *generator) startScenarioEx(quadrant, template, source string, index, splitOverride, requestOnlyOverride, decayOverride int) *scenarioCtx {
	g.groupID++
	split := int(splitFor(index))
	if splitOverride >= 0 {
		split = splitOverride
	}
	reqOnly := requestOnlyFor(index)
	if requestOnlyOverride >= 0 {
		reqOnly = requestOnlyOverride != 0
	}
	decay := enableDecayFor(index)
	if decayOverride >= 0 {
		decay = decayOverride != 0
	}
	return &scenarioCtx{
		g: g, groupID: g.groupID, split: split, quadrant: quadrant, template: template,
		source: source, requestOnly: reqOnly, decay: decay,
	}
}
func (s *scenarioCtx) finish(rec SessionRecord, observableMask uint8, pureBehavioral bool) {
	g := s.g
	if rec.SessionGroup == "" {
		rec.SessionGroup = fmt.Sprintf("sg_%s_%d", sanitizeGroupName(s.template), s.groupID)
	}
	if rec.Source == "" {
		rec.Source = s.source
	}
	rec.ObservableMask = observableMask
	if s.decay && len(rec.Packets) >= 6 && rec.Family != 6 {
		mid := len(rec.Packets) / 2
		if rec.Packets[mid].TsOffsetMs-rec.Packets[mid-1].TsOffsetMs < 65_000 {
			pauseMs := 75_000 + float64((s.groupID*37)%210_000)
			for j := mid; j < len(rec.Packets); j++ {
				rec.Packets[j].TsOffsetMs += pauseMs
			}
		}
	}
	warm := len(rec.WarmBackground) > 0
	g.sessions = append(g.sessions, rec)
	g.groups = append(g.groups, GroupMetaRecord{GroupID: s.groupID, SessionGroup: rec.SessionGroup, SourceGroup: s.source, TemplateGroup: s.template, Quadrant: s.quadrant, Split: s.split, Label: rec.Label, Family: rec.Family, RequestOnly: s.requestOnly, WarmTable: warm, PureBehavioral: pureBehavioral, EnableDecay: s.decay})
}
func sanitizeGroupName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
func (g *generator) attackPayloadSplit(split int, kind string, idx int) string {
	pool := g.c.pools[poolForSplit(split)]
	if list := pool.attackKinds[kind]; len(list) > 0 {
		return pickString(list, idx)
	}
	if len(pool.attackMisc) > 0 {
		return pickString(pool.attackMisc, idx)
	}
	return subtleProbe(kind, idx)
}
func (g *generator) underwaterForSplit(split int, tier byte, idx int) string {
	sp := poolForSplit(split)
	if tier == 'B' && len(g.underwaterB[sp]) > 0 {
		return pickString(g.underwaterB[sp], idx)
	}
	if tier == 'A' && len(g.underwaterA[sp]) > 0 {
		return pickString(g.underwaterA[sp], idx)
	}
	if len(g.underwaterAll[sp]) > 0 {
		return pickString(g.underwaterAll[sp], idx)
	}
	return g.attackPayloadSplit(split, "xss", idx)
}
func (g *generator) pickStrongUnderwater(split, idx int) string {
	sp := poolForSplit(split)
	all := g.underwaterAll[sp]
	if len(all) > 0 {
		top := len(all) / 3
		if top < 1 {
			top = 1
		}
		return all[((idx%top)+top)%top]
	}
	if len(g.underwaterA[sp]) > 0 {
		return pickString(g.underwaterA[sp], idx)
	}
	return g.attackPayloadSplit(split, "xss", idx)
}
func (g *generator) pickCampaignUnderwater(split, mode, campaignIdx, actorSeq int, vary bool) string {
	sp := poolForSplit(split)
	for off := 0; off < 8; off++ {
		cue := ((campaignIdx % 8) + off + 8) % 8
		list := g.underwaterByCue[sp][cue]
		if mode == 1 && len(g.underwaterPostByCue[sp][cue]) > 0 {
			list = g.underwaterPostByCue[sp][cue]
		}
		if len(list) == 0 {
			continue
		}
		if !vary || len(list) == 1 {
			return list[((campaignIdx%len(list))+len(list))%len(list)]
		}
		return list[(((campaignIdx*7+actorSeq*3)%len(list))+len(list))%len(list)]
	}
	return g.pickStrongUnderwater(split, campaignIdx*17)
}
