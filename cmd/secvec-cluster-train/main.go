//go:build minirehs_regions

// Command secvec-cluster-train builds an authentic 104d stateful secondary
// analysis corpus from local datasets and realistic multi-packet HTTP and
// payload scenarios. It never ships a model; fit.py trains the SVHCLU01 file.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/secvec"
)

const (
	stateRowBytes   = 432
	milestoneFinal  = 0
	baseTimestampNs = int64(1_700_000_000_000) * int64(1_000_000)
)

type datasetRow struct {
	ID              string  `json:"id"`
	Label           string  `json:"label"`
	HintLabel       string  `json:"hint_label"`
	Payload         string  `json:"payload"`
	IsHardNegative  bool    `json:"is_hard_negative"`
	HardNeg         bool    `json:"hard_neg"`
	IsNeedle        bool    `json:"is_needle"`
	Split           string  `json:"split"`
	Origin          string  `json:"origin"`
	Genre           string  `json:"genre"`
	Source          string  `json:"source"`
	Product         string  `json:"product"`
	RawRequest      string  `json:"raw_request"`
	RawReq          string  `json:"raw_req"`
	RawResponse     string  `json:"raw_response"`
	RawResp         string  `json:"raw_resp"`
	LatencyMs       float64 `json:"latency_ms"`
	ExpectedTraffic string  `json:"expected_traffic"`
	RouteGroup      string  `json:"route_group"`
	ReqClass        string  `json:"req_class"`
	RespClass       string  `json:"resp_class"`
	TfcClass        string  `json:"tfc_class"`
}

func (r datasetRow) effectiveLabel() string {
	if r.Label != "" {
		return r.Label
	}
	return r.HintLabel
}

func (r datasetRow) effectiveHardNeg() bool { return r.IsHardNegative || r.HardNeg }

func (r datasetRow) effectiveRawReq() string {
	if r.RawRequest != "" {
		return r.RawRequest
	}
	return r.RawReq
}

func (r datasetRow) effectiveRawResp() string {
	if r.RawResponse != "" {
		return r.RawResponse
	}
	return r.RawResp
}

type textSample struct {
	Payload string
	Label   string
	Genre   string
}

type sessionPacket struct {
	TsOffsetMs  float64 `json:"ts_offset_ms"`
	ClientIP    string  `json:"client_ip"`
	StatusCode  int     `json:"status_code"`
	LatencyMs   float64 `json:"latency_ms"`
	RawRequest  string  `json:"raw_request"`
	RawReq      string  `json:"raw_req"`
	RawResponse string  `json:"raw_response"`
}

func (p sessionPacket) rawReq() string {
	if p.RawRequest != "" {
		return p.RawRequest
	}
	return p.RawReq
}

type sessionRow struct {
	SessionGroup string          `json:"session_group"`
	Source       string          `json:"source"`
	Label        int             `json:"label"`
	Family       int             `json:"family"`
	AllowedViews []string        `json:"allowed_views"`
	Packets      []sessionPacket `json:"packets"`
}

type corpusPool struct {
	benignNormal []textSample
	oodBenign    []textSample
	hardTech     []textSample
	attackKinds  map[string][]string
	attackMisc   []string
	crawlerUA    []string
	reconUA      []string
	flows        []datasetRow
	sessions     []sessionRow
}

func newCorpusPool() *corpusPool {
	return &corpusPool{attackKinds: make(map[string][]string)}
}

type corpus struct {
	pools            [3]*corpusPool
	quarantinedSkips int
}

func readJSONL(path string, visit func(datasetRow)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row datasetRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		visit(row)
	}
	return sc.Err()
}

func splitHash64(key string) uint64 {
	s := strings.ToLower(strings.TrimSpace(key))
	sum := sha256.Sum256([]byte(s))
	h := binary.LittleEndian.Uint64(sum[:8])
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

func contentPool(key string) int {
	r := splitHash64(key) % 10
	switch {
	case r < 6:
		return 0
	case r < 8:
		return 1
	default:
		return 2
	}
}

func normHash(s string) [32]byte {
	return sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(s))))
}

func addHoldoutHash(dst map[[32]byte]bool, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	dst[normHash(raw)] = true
	if un, err := url.QueryUnescape(raw); err == nil && un != raw {
		dst[normHash(un)] = true
	}
	if un, err := url.PathUnescape(raw); err == nil && un != raw {
		dst[normHash(un)] = true
	}
}

func isQuarantinedHoldout(hold map[[32]byte]bool, raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	if hold[normHash(raw)] {
		return true
	}
	if un, err := url.QueryUnescape(raw); err == nil && un != raw && hold[normHash(un)] {
		return true
	}
	if un, err := url.PathUnescape(raw); err == nil && un != raw && hold[normHash(un)] {
		return true
	}
	return false
}

func appendCapped(dst *[]textSample, sample textSample, capN int) {
	if len(*dst) >= capN || sample.Payload == "" {
		return
	}
	*dst = append(*dst, sample)
}

func attackKind(label string) string {
	switch label {
	case "AtkSQLi":
		return "sqli"
	case "AtkXSS":
		return "xss"
	case "AtkCMDi", "AtkCodeWebShell", "AtkJNDI":
		return "cmdi"
	case "AtkPathTraversal":
		return "path"
	case "AtkSSTI":
		return "ssti"
	case "AtkNoSQLiLDAPi", "AtkAuthTamper", "AtkPromptInjection", "AtkDeserialization",
		"AtkXXE", "AtkSSRF", "AtkOpenRedirect", "AtkCRLF":
		return "misc"
	default:
		if strings.HasPrefix(label, "Atk") {
			return "misc"
		}
		return ""
	}
}

func forbiddenRowSplit(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "wild_holdout", "holdout", "test":
		return true
	}
	return false
}

func shuffleTextSamples(list []textSample) {
	for i := len(list) - 1; i > 0; i-- {
		j := int(hashU(uint64(i)*0x9e3779b97f4a7c15+0xd1b54a32d192ed03) * float64(i+1))
		if j > i {
			j = i
		}
		list[i], list[j] = list[j], list[i]
	}
}

func loadCorpus(dir, extraJSONL, sessionJSONL string) (*corpus, error) {
	hold := make(map[[32]byte]bool)
	c := &corpus{}
	for i := range c.pools {
		c.pools[i] = newCorpusPool()
	}
	// Build the strict holdout quarantine index before loading anything.
	if err := readJSONL(filepath.Join(dir, "wild_github_benchmark.jsonl"), func(row datasetRow) {
		if row.Split == "wild_holdout" || row.Split == "holdout" || row.IsNeedle {
			addHoldoutHash(hold, row.Payload)
			addHoldoutHash(hold, row.effectiveRawReq())
		}
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "payloads_hackskills_patt.jsonl"), func(row datasetRow) {
		if row.Split == "holdout" || row.Split == "wild_holdout" || row.IsNeedle {
			addHoldoutHash(hold, row.Payload)
			addHoldoutHash(hold, row.effectiveRawReq())
		}
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "crawler_identity_holdout.jsonl"), func(row datasetRow) {
		addHoldoutHash(hold, row.Payload)
		addHoldoutHash(hold, row.effectiveRawReq())
	}); err != nil {
		return nil, err
	}

	addAttackToPool := func(pool *corpusPool, label, payload string) {
		if payload == "" || len(payload) > 600 {
			return
		}
		kind := attackKind(label)
		if kind == "" {
			return
		}
		if len(pool.attackKinds[kind]) < 8000 {
			pool.attackKinds[kind] = append(pool.attackKinds[kind], payload)
		}
		if len(pool.attackMisc) < 10000 {
			pool.attackMisc = append(pool.attackMisc, payload)
		}
	}
	addSample := func(row datasetRow, allowHardLength int) {
		payload := row.Payload
		if payload == "" {
			return
		}
		if row.IsNeedle || forbiddenRowSplit(row.Split) || isQuarantinedHoldout(hold, payload) {
			c.quarantinedSkips++
			return
		}
		pool := c.pools[contentPool(payload)]
		label := row.effectiveLabel()
		if strings.HasPrefix(label, "Atk") {
			addAttackToPool(pool, label, payload)
			return
		}
		if label == "BenignCrawlerBot" {
			if len(pool.crawlerUA) < 3000 {
				pool.crawlerUA = append(pool.crawlerUA, payload)
			}
			return
		}
		if label == "ReconScannerProbe" {
			if len(pool.reconUA) < 3000 {
				pool.reconUA = append(pool.reconUA, payload)
			}
			return
		}
		if !strings.HasPrefix(label, "Benign") {
			return
		}
		sample := textSample{Payload: payload, Label: label, Genre: row.Genre}
		if row.effectiveHardNeg() {
			if len(payload) >= 16 && len(payload) <= allowHardLength {
				appendCapped(&pool.hardTech, sample, 20000)
			}
			return
		}
		if len(payload) <= 512 {
			appendCapped(&pool.benignNormal, sample, 2200)
		}
	}

	if err := readJSONL(filepath.Join(dir, "wild_github_benchmark.jsonl"), func(row datasetRow) {
		addSample(row, 2048)
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "payloads_hackskills_patt.jsonl"), func(row datasetRow) {
		addSample(row, 1024)
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "external_ood_train.jsonl"), func(row datasetRow) {
		addSample(row, 2048)
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "crawler_identity_train.jsonl"), func(row datasetRow) {
		addSample(row, 1024)
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "http_flows.jsonl"), func(row datasetRow) {
		raw := row.effectiveRawReq()
		if raw == "" {
			return
		}
		if forbiddenRowSplit(row.Split) || row.IsNeedle || isQuarantinedHoldout(hold, raw) || isQuarantinedHoldout(hold, row.effectiveRawResp()) {
			c.quarantinedSkips++
			return
		}
		pool := c.pools[contentPool(raw)]
		pool.flows = append(pool.flows, row)
	}); err != nil {
		return nil, err
	}

	// Extra local corpora (payloads, UA rows, CRS/Nuclei probes, bilateral flows).
	if strings.TrimSpace(extraJSONL) != "" {
		for _, path := range strings.Split(extraJSONL, ",") {
			path = strings.TrimSpace(path)
			if path == "" {
				continue
			}
			if err := readJSONL(path, func(row datasetRow) {
				if row.IsNeedle || forbiddenRowSplit(row.Split) {
					c.quarantinedSkips++
					return
				}
				rawReq := row.effectiveRawReq()
				rawResp := row.effectiveRawResp()
				if isQuarantinedHoldout(hold, row.Payload) || isQuarantinedHoldout(hold, rawReq) || isQuarantinedHoldout(hold, rawResp) {
					c.quarantinedSkips++
					return
				}
				if rawReq != "" {
					key := rawReq
					if key == "" {
						key = row.Payload
					}
					pool := c.pools[contentPool(key)]
					pool.flows = append(pool.flows, row)
					return
				}
				addSample(row, 16384)
			}); err != nil {
				return nil, fmt.Errorf("extra-jsonl %s: %w", path, err)
			}
		}
	}

	// Multi-packet session JSONL files.
	if strings.TrimSpace(sessionJSONL) != "" {
		for _, path := range strings.Split(sessionJSONL, ",") {
			path = strings.TrimSpace(path)
			if path == "" {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				var sess sessionRow
				if err := json.Unmarshal([]byte(line), &sess); err != nil {
					f.Close()
					return nil, fmt.Errorf("parse session %s: %w", path, err)
				}
				if sess.SessionGroup == "" || len(sess.Packets) == 0 {
					continue
				}
				bad := false
				for _, pkt := range sess.Packets {
					if isQuarantinedHoldout(hold, pkt.rawReq()) || isQuarantinedHoldout(hold, pkt.RawResponse) {
						bad = true
						break
					}
				}
				if bad {
					c.quarantinedSkips++
					continue
				}
				pool := c.pools[contentPool(sess.SessionGroup)]
				pool.sessions = append(pool.sessions, sess)
			}
			err = sc.Err()
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("session-jsonl %s: %w", path, err)
			}
		}
	}

	for si := 0; si < 3; si++ {
		shuffleTextSamples(c.pools[si].hardTech)
		shuffleTextSamples(c.pools[si].benignNormal)
		shuffleTextSamples(c.pools[si].oodBenign)
	}

	// Seed split-owned generated probe primitives and base sensitive paths.
	kinds := []string{"sqli", "xss", "cmdi", "path", "ssti", "misc"}
	for si := 0; si < 3; si++ {
		p := c.pools[si]
		for _, kind := range kinds {
			for n := 0; n < 12; n++ {
				for _, v := range []string{subtleProbe(kind, n), mutateProbe(subtleProbe(kind, n), n)} {
					if v == "" || isQuarantinedHoldout(hold, v) || contentPool(v) != si {
						continue
					}
					addAttackToPool(p, "AtkMisc", v)
				}
			}
		}
		for n, path := range baseSensitivePaths() {
			_ = n
			if isQuarantinedHoldout(hold, path) || contentPool(path) != si {
				continue
			}
			addAttackToPool(p, "AtkPathTraversal", path)
		}
	}

	for si := 0; si < 3; si++ {
		p := c.pools[si]
		if len(p.crawlerUA) == 0 {
			ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
			if contentPool(ua) == si {
				p.crawlerUA = append(p.crawlerUA, ua)
			}
		}
		if len(p.reconUA) == 0 {
			ua := fmt.Sprintf("Mozilla/5.0 (compatible; ReconScanner/1.%d; +https://scanner.example/)", si)
			p.reconUA = append(p.reconUA, ua)
		}
	}
	return c, nil
}

// ==================== Raw request builders ====================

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
	switch ((i % 6) + 6) % 6 {
	case 0:
		return "python-requests/2.31.0"
	case 1:
		return "python-httpx/0.27.0"
	case 2:
		return "curl/8.4.0"
	case 3:
		return "Go-http-client/1.1"
	case 4:
		return "python-httpx/0.27.0 claude-agent"
	default:
		return "Go-http-client/1.1 codex-agent"
	}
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

func headerProfileSelectors(idx int) (int, bool) {
	r := (idx*29 + 7) % 100
	if r < 0 {
		r = -r
	}
	if r < 30 {
		if r%2 == 0 {
			return 4, false
		}
		return 0, false
	}
	switch {
	case r < 54:
		return 1, true
	case r < 77:
		return 2, true
	default:
		return 3, true
	}
}

func attackProfileSelectors(idx int) (int, bool) {
	r := (idx*37 + 13) % 100
	if r < 0 {
		r = -r
	}
	if r < 48 {
		p := 1 + ((idx%3)+3)%3
		return p, true
	}
	if r < 70 {
		return 0, true
	}
	return 4, false
}

func profileHeaderCount(profile int, group uint64, user int) int {
	switch profile {
	case 0:
		return 2 + int((group+uint64(user))%3) // 2..4
	case 1:
		return 4 + int((group+uint64(user))%3) // 4..6
	case 2:
		return 8 + int((group*3+uint64(user))%7) // 8..14
	case 3:
		return 5 + int((group*5+uint64(user))%6) // 5..10
	default:
		return 3 + int((group*7+uint64(user))%5) // 3..7
	}
}

func clientHeaders(profile int, group uint64, user int, withAuth bool) string {
	return clientHeadersUA(profile, group, user, withAuth, "")
}

func clientHeadersUA(profile int, group uint64, user int, withAuth bool, uaOverride string) string {
	ua := browserUA(user)
	if profile == 0 {
		ua = toolUA(int(group) + user)
	}
	if uaOverride != "" {
		ua = uaOverride
	}
	var b strings.Builder
	switch profile {
	case 0:
		b.WriteString("User-Agent: " + ua + "\r\n")
		b.WriteString("Accept: application/json\r\n")
		if withAuth {
			if user%2 == 0 {
				b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
			} else {
				b.WriteString("X-Api-Key: sk-" + mixHex(group*17+uint64(user), 24) + "\r\n")
			}
		}
	case 1:
		b.WriteString("User-Agent: " + ua + "\r\n")
		b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
		b.WriteString("Accept: application/json\r\n")
		b.WriteString("X-Requested-With: XMLHttpRequest\r\n")
		if withAuth {
			b.WriteString(compactCookieFor("us", group, user, user%2 == 0))
			b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
		}
	case 2:
		b.WriteString("User-Agent: " + ua + "\r\n")
		b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
		b.WriteString("Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\n")
		b.WriteString("Sec-Fetch-Mode: navigate\r\n")
		b.WriteString("Sec-Fetch-Site: same-origin\r\n")
		b.WriteString("Sec-Fetch-Dest: document\r\n")
		b.WriteString("Sec-Fetch-User: ?1\r\n")
		extras := []string{
			"Sec-CH-UA-Mobile: ?0\r\n",
			"Sec-CH-UA-Platform: \"macOS\"\r\n",
			"Sec-CH-UA: \"Chromium\";v=\"124\"\r\n",
			"Upgrade-Insecure-Requests: 1\r\n",
			"Cache-Control: max-age=0\r\n",
			"Referer: https://portal.example.com/search?q=%E4%BC%81%E4%B8%9A%E6%8A%A5%E8%A1%A8\r\n",
		}
		nExtra := int((group + uint64(user)) % 4)
		for k := 0; k < nExtra; k++ {
			b.WriteString(extras[(int(group)+user+k)%len(extras)])
		}
		if withAuth {
			b.WriteString(compactCookieFor("us", group, user, true))
			b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
		}
	case 3:
		b.WriteString("User-Agent: " + ua + "\r\n")
		b.WriteString("Accept: application/json,text/html;q=0.8,*/*;q=0.5\r\n")
		b.WriteString("Accept-Encoding: gzip, deflate\r\n")
		b.WriteString(fmt.Sprintf("X-Forwarded-For: 203.0.113.%d\r\n", 10+int(group%200)))
		b.WriteString("Via: 1.1 edge-proxy-" + mixHex(group+7, 4) + "\r\n")
		b.WriteString("X-Request-Id: req-" + mixHex(group*11+uint64(user), 12) + "\r\n")
		if int((group+uint64(user))%2) == 0 {
			b.WriteString("Cache-Control: no-cache\r\n")
		}
		if int((group+uint64(user))%3) == 0 {
			b.WriteString("X-Real-IP: 198.51.100." + strconv.Itoa(20+int((group+uint64(user))%100)) + "\r\n")
		}
		if withAuth {
			b.WriteString(compactCookieFor("px", group, user, true))
			b.WriteString("Authorization: " + authBearer(group, user) + "\r\n")
		}
	default: // profile 4 anonymous public visitor
		b.WriteString("User-Agent: " + ua + "\r\n")
		b.WriteString("Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\n")
		b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
		if int(group+uint64(user))%2 == 0 {
			b.WriteString("Accept-Encoding: gzip, deflate\r\n")
		}
		if int(group+uint64(user))%3 == 0 {
			b.WriteString("Cache-Control: max-age=0\r\n")
		}
		if int(group+uint64(user))%4 == 0 {
			b.WriteString("DNT: 1\r\n")
		}
		if int(group+uint64(user))%5 == 0 {
			b.WriteString("Connection: keep-alive\r\n")
		}
	}
	return b.String()
}

func cfStealthHeaders(group uint64, user int) string {
	var b strings.Builder
	b.WriteString("User-Agent: " + chromeUA(user) + "\r\n")
	b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
	b.WriteString("Accept: application/json,text/html;q=0.9,*/*;q=0.8\r\n")
	b.WriteString("Sec-Fetch-Mode: cors\r\n")
	b.WriteString("Sec-Fetch-Site: same-origin\r\n")
	b.WriteString("Sec-Fetch-Dest: empty\r\n")
	b.WriteString("Sec-Fetch-User: ?1\r\n")
	b.WriteString("Sec-CH-UA-Platform: \"macOS\"\r\n")
	b.WriteString("Sec-CH-UA-Mobile: ?0\r\n")
	b.WriteString("Sec-CH-UA: \"Chromium\";v=\"124\"\r\n")
	b.WriteString("Upgrade-Insecure-Requests: 1\r\n")
	b.WriteString(fmt.Sprintf("Cookie: connect.sid=s%%3A%s; gy_session=%s; _ga=GA1.2.%d.%d\r\n",
		mixHex(group*13+uint64(user)*7, 28), mixHex(group*29+uint64(user)*3+1, 24),
		2000+int(group%90000), 300+user))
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
	var b strings.Builder
	b.WriteString("User-Agent: " + chromeUA(user) + "\r\n")
	b.WriteString("Accept: application/json\r\n")
	b.WriteString(fmt.Sprintf("Cookie: connect.sid=s%%3A%s; _ga=GA1.2.%d.%d\r\n",
		mixHex(group*17+uint64(user), 20), 3000+int(group%100000), 500+user))
	if int(group+uint64(user))%2 == 0 {
		b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
	}
	return b.String()
}

func rawGET(host, path, headers string) []byte {
	return []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n" + headers + "\r\n")
}

func rawPOST(host, path, headers string, body []byte) []byte {
	var b strings.Builder
	b.Grow(len(path) + len(headers) + len(body) + 128)
	b.WriteString("POST ")
	b.WriteString(path)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(host)
	b.WriteString("\r\n")
	b.WriteString(headers)
	b.WriteString("Content-Length: ")
	b.WriteString(strconv.Itoa(len(body)))
	b.WriteString("\r\n\r\n")
	b.Write(body)
	return []byte(b.String())
}

func jsonBytes(fields map[string]any) []byte {
	b, _ := json.Marshal(fields)
	return b
}

func statusFromResponse(resp string) int {
	line := resp
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) >= 2 {
		if code, err := strconv.Atoi(fields[1]); err == nil {
			return code
		}
	}
	return 200
}

func ip4(a, b, c, d int) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)})
}

func pickSample(pool []textSample, i int) string {
	if len(pool) == 0 {
		return "quarterly operations review notes and documentation update"
	}
	if i < 0 {
		i = -i
	}
	return pool[((i%len(pool))+len(pool))%len(pool)].Payload
}

func pickString(pool []string, i int) string {
	if len(pool) == 0 {
		return "neutral probe value"
	}
	if i < 0 {
		i = -i
	}
	return pool[((i%len(pool))+len(pool))%len(pool)]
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

// ==================== Scenario runner and emission ====================

type generator struct {
	c       *corpus
	d       *secvec.HTTPDetector
	cfg     secvec.HTTPMultiConfig
	w       *secvec.HTTPRegionWorkspace
	pmodel  *secvec.Model
	sc      *secvec.StateClusterer
	scDecay *secvec.StateClusterer
	rows    bytes.Buffer

	normalPools     [3][]textSample
	cmsPools        [3]map[string][]string
	cmsCF           [3][]string
	hardPortalPools [3][]textSample
	underwaterKinds [3]map[string][]string
	underwaterAll   [3][]string
	reconPathPools  [3][]string

	seen       map[[secvec.DimStateModelActive]float32]uint8
	groupID    uint64
	nextRecord uint64
	totalRows  int

	quadrantRows      map[string]int
	cmsWork           map[string][]string
	splitRows         map[int]int
	familyRows        map[int]int
	splitFamilyRows   map[int]map[int]int
	quadrantScenarios map[string]int
	metaFile          *os.File
}

type emitKey struct {
	view  secvec.ClusterViewKind
	key   uint64
	count uint32
	fam   uint8
}

type scenarioRun struct {
	g           *generator
	sc          *secvec.StateClusterer
	groupID     uint64
	split       uint8
	quadrant    string
	category    string
	salt        [32]byte
	nowNs       int64
	allowed     uint8
	onlyAttack  bool
	requestOnly bool
	decay       bool
	decayPaused bool
	emitSingle  bool
	attack      [3]map[uint64]uint8
	emitted     map[emitKey]bool
	snapshot    []secvec.StateClusterSummary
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
		return 0
	case r < 8:
		return 1
	default:
		return 2
	}
}

func (g *generator) startScenario(quadrant, category string, index int, allowed uint8, onlyAttack bool) *scenarioRun {
	return g.startScenarioEx(quadrant, category, index, allowed, onlyAttack, -1, -1, -1, 0)
}

func (g *generator) startScenarioEx(quadrant, category string, index int, allowed uint8, onlyAttack bool, splitOverride, requestOnlyOverride, decayOverride, salt int) *scenarioRun {
	g.groupID++
	split := splitFor(index)
	if splitOverride >= 0 {
		split = uint8(splitOverride)
	}
	requestOnly := (index*13+salt*7+3)%20 < 7
	if requestOnlyOverride >= 0 {
		requestOnly = requestOnlyOverride != 0
	}
	decay := ((index*7+3+salt*5)%20 < 7)
	if decayOverride >= 0 {
		decay = decayOverride != 0
	}
	sc := g.sc
	if decay {
		sc = g.scDecay
	}
	sc.Reset()
	g.quadrantScenarios[quadrant]++
	run := &scenarioRun{
		g:           g,
		sc:          sc,
		groupID:     g.groupID,
		split:       split,
		quadrant:    quadrant,
		category:    category,
		salt:        scenarioSalt(g.groupID),
		nowNs:       baseTimestampNs + int64(g.groupID%10000)*int64(100_000_000),
		allowed:     allowed,
		onlyAttack:  onlyAttack,
		requestOnly: requestOnly,
		decay:       decay,
		emitted:     make(map[emitKey]bool),
	}
	for i := range run.attack {
		run.attack[i] = make(map[uint64]uint8)
	}
	return run
}

func (r *scenarioRun) markAttack(view secvec.ClusterViewKind, key uint64, fam uint8) {
	if key != 0 && int(view) >= 0 && int(view) < len(r.attack) {
		r.attack[view][key] = fam
	}
}

func (r *scenarioRun) hasAttack() bool {
	for v := range r.attack {
		if len(r.attack[v]) > 0 {
			return true
		}
	}
	return false
}

func (r *scenarioRun) consume(obs secvec.StateObservation, attackFam uint8) {
	assess := r.sc.ObserveLive(obs)
	if attackFam != 0 {
		refs := assess.Refs
		r.markAttack(secvec.ClusterViewActor, refs.ActorKey, attackFam)
		r.markAttack(secvec.ClusterViewRouteShape, refs.RouteKey, attackFam)
		r.markAttack(secvec.ClusterViewCampaign, refs.CampaignKey, attackFam)
	}
	r.g.maybeEmit(r, false)
}

func (r *scenarioRun) httpObserve(raw []byte, meta secvec.ObserveMeta, attackFam uint8) {
	meta.RecordID = r.g.nextRecord
	r.g.nextRecord++
	meta.TimestampNs = r.nowNs
	meta.TenantSalt = r.salt
	if !meta.ClientAddr.IsValid() {
		meta.ClientAddr = ip4(198, 51, 100, 10)
	}
	if r.requestOnly {
		meta.StatusCode = 0
		meta.LatencyMs = 0
	}
	if meta.TLS == nil {
		u := hashU(r.groupID*0x9e3779b97f4a7c15 + meta.RecordID*0xbf58476d1ce4e5b9)
		switch {
		case u < 0.70:
			meta.TLS = &secvec.TLSInfo{Present: true, Version: 0x0303, CipherCount: 4, ExtensionCount: 4, ALPN: "http/1.1", SNI: "portal.example.com", SelfSignedOrBad: true}
		case u < 0.90:
			meta.TLS = &secvec.TLSInfo{Present: true, Version: 0x0303, CipherCount: 8, ExtensionCount: 10, ALPN: "h2", SNI: "portal.example.com"}
		}
	}
	_, obs, err := r.g.d.ObserveResultInto(raw, r.g.cfg, nil, r.g.w, secvec.HTTPInputComplete, meta)
	if err != nil {
		panic(err)
	}
	r.consume(obs, attackFam)
}

func (r *scenarioRun) payloadObserve(raw []byte, meta secvec.ObserveMeta, attackFam uint8) {
	meta.RecordID = r.g.nextRecord
	r.g.nextRecord++
	meta.TimestampNs = r.nowNs
	meta.TenantSalt = r.salt
	if !meta.ClientAddr.IsValid() {
		meta.ClientAddr = ip4(198, 51, 100, 11)
	}
	if r.requestOnly {
		meta.StatusCode = 0
		meta.LatencyMs = 0
	}
	_, obs, err := r.g.pmodel.ObservePayloadResult(raw, secvec.PayloadResultOptions{}, meta)
	if err != nil {
		panic(err)
	}
	r.consume(obs, attackFam)
}

func (r *scenarioRun) advance(delayMs float64, k, total int) {
	if r.decay && !r.decayPaused && total > 4 && k == total/2 {
		extra := 75_000 + float64((r.groupID*37)%286)*1000
		r.nowNs += int64(extra * 1e6)
		r.decayPaused = true
	}
	r.nowNs += int64(delayMs * 1e6)
}

func (r *scenarioRun) benignStatus(seed uint64) (int, float64) {
	if r.requestOnly {
		return 0, 0
	}
	noise := 6 + float64((r.groupID*7+seed)%9) // 6..14%
	if int(hashU(r.groupID*131+seed)*100)%100 < int(noise) {
		errs := [...]int{404, 400, 422, 429, 502, 503}
		return errs[int(hashU(seed^0x77)*6)%6], 18 + float64(int(hashU(seed+3)*14))
	}
	return 200, 14 + float64(int(hashU(seed^0x33)*14))
}

func (r *scenarioRun) attackStatus(seed uint64) (int, float64) {
	if r.requestOnly {
		return 0, 0
	}
	u := hashU(r.groupID*197+seed) * 100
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

func (r *scenarioRun) finish() {
	r.g.maybeEmit(r, true)
}

func milestoneCount(count uint32) bool {
	return count >= 2 && bits.Len32(count)-bits.TrailingZeros32(count) <= 2
}

func (g *generator) maybeEmit(r *scenarioRun, final bool) {
	if r.onlyAttack && !r.hasAttack() {
		return
	}
	minCount := uint32(2)
	if r.emitSingle {
		minCount = 1
	}
	r.snapshot = r.sc.SnapshotInto(r.snapshot[:0], minCount)
	for i := range r.snapshot {
		s := &r.snapshot[i]
		view := s.View
		if view > secvec.ClusterViewCampaign {
			continue
		}
		if r.allowed&(1<<uint8(view)) == 0 {
			continue
		}
		fam := r.attack[view][s.Key]
		if r.onlyAttack && fam == 0 {
			continue
		}
		if !final && !milestoneCount(s.Count) {
			continue
		}
		if fam == 5 && s.UniqueActors < 4 {
			continue
		}
		ek := emitKey{view: view, key: s.Key, count: s.Count, fam: fam}
		if r.emitted[ek] {
			continue
		}
		r.emitted[ek] = true
		g.emitRow(r, s, fam)
	}
}

func (g *generator) emitRow(r *scenarioRun, s *secvec.StateClusterSummary, attackFam uint8) {
	vec := secvec.BuildStateModelVector(&s.Features, s.View)
	var key [secvec.DimStateModelActive]float32
	copy(key[:], vec[:secvec.DimStateModelActive])
	if prev, ok := g.seen[key]; ok && prev != r.split {
		return
	}
	if _, ok := g.seen[key]; !ok {
		g.seen[key] = r.split
	}
	var row [stateRowBytes]byte
	label := uint8(0)
	family := uint8(0)
	if attackFam != 0 {
		label = 1
		family = attackFam
	}
	flags := uint8(0)
	if s.MayResolveBenign {
		flags |= 1
	}
	flags |= uint8(s.View&3) << 1
	if r.requestOnly {
		flags |= 8
	}
	row[0] = r.split
	row[1] = label
	row[2] = family
	row[3] = flags
	binary.LittleEndian.PutUint32(row[4:8], s.Count)
	binary.LittleEndian.PutUint64(row[8:16], r.groupID)
	for i := 0; i < secvec.DimStateModelVec; i++ {
		binary.LittleEndian.PutUint32(row[16+4*i:], math.Float32bits(vec[i]))
	}
	g.rows.Write(row[:])
	g.totalRows++
	g.quadrantRows[r.quadrant]++
	g.splitRows[int(r.split)]++
	g.familyRows[int(family)]++
	if g.splitFamilyRows[int(r.split)] == nil {
		g.splitFamilyRows[int(r.split)] = make(map[int]int)
	}
	g.splitFamilyRows[int(r.split)][int(family)]++
}

// ==================== Preselection ====================

func (g *generator) preselectNormalPayloads(pool *corpusPool) []textSample {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(0x4e6f726d616c)
	seen := make(map[string]bool)
	out := make([]textSample, 0, 800)
	idx := 0
	appendScreened := func(sample textSample) {
		if sample.Payload == "" || seen[sample.Payload] || len(out) >= 760 {
			return
		}
		idx++
		meta := secvec.ObserveMeta{
			RecordID:    uint64(800000 + idx),
			TimestampNs: baseTimestampNs + int64(idx)*int64(200_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(198, 51, 100, 20+idx%20),
			StatusCode:  200,
			LatencyMs:   float64(18 + idx%11),
		}
		pRes, _, err := g.pmodel.ObservePayloadResult([]byte(sample.Payload), secvec.PayloadResultOptions{}, meta)
		if err != nil || pRes.Alert {
			return
		}
		getPath := "/api/v1/catalog/search?q=" + url.QueryEscape(sample.Payload) + "&page=1"
		getRaw := rawGET("portal.example.com", getPath, clientHeaders(2, 0x88, idx%9, true))
		hRes, _, err := g.d.ObserveResultInto(getRaw, screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
		if err != nil || hRes.Alert || !hRes.Coverage.Complete || hRes.ProtocolAnomaly {
			return
		}
		postMeta := meta
		postMeta.RecordID++
		postMeta.TimestampNs += int64(200_000_000)
		headers := clientHeaders(2, 0x88, idx%9, true) + "Content-Type: application/json\r\n"
		body := jsonBytes(map[string]any{
			"article_id": 20000 + idx,
			"title":      "Operations review",
			"content":    sample.Payload,
		})
		postRaw := rawPOST("portal.example.com", "/api/v1/documents/preview", headers, body)
		pHttpRes, _, err := g.d.ObserveResultInto(postRaw, screenCfg, nil, screenW, secvec.HTTPInputComplete, postMeta)
		if err != nil || pHttpRes.Alert || !pHttpRes.Coverage.Complete || pHttpRes.ProtocolAnomaly {
			return
		}
		seen[sample.Payload] = true
		out = append(out, sample)
	}
	cands := make([]textSample, 0, 3000)
	seenC := make(map[string]bool)
	for _, list := range [][]textSample{pool.benignNormal, pool.oodBenign} {
		for _, sm := range list {
			if sm.Payload != "" && !seenC[sm.Payload] {
				seenC[sm.Payload] = true
				cands = append(cands, sm)
			}
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return len(cands[i].Payload) < len(cands[j].Payload) })
	for lo, hi := 0, len(cands)-1; lo <= hi && len(out) < 760; lo, hi = lo+1, hi-1 {
		appendScreened(cands[lo])
		if hi > lo && len(out) < 760 {
			appendScreened(cands[hi])
		}
	}
	return out
}

func (g *generator) preselectCMSPayloads(pool *corpusPool) map[string][]string {
	cmsWork := make(map[string][]string)
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(0x51a7c0de)
	seen := make(map[string]bool)
	attempts := 0
	for _, sample := range pool.hardTech {
		if attempts > 1400 {
			break
		}
		if len(cmsWork) >= 6 && len(cmsWork[sample.Label]) >= 40 {
			continue
		}
		if seen[sample.Payload] || len(sample.Payload) > 16384 {
			continue
		}
		attempts++
		body := jsonBytes(map[string]any{"article_id": 20000 + attempts, "title": "Operations " + sample.Label, "content": sample.Payload})
		headers := clientHeaders(2, 0x99, attempts%9, true) + "Content-Type: application/json\r\n"
		raw := rawPOST("cms.example.com", "/cms/articles/save", headers, body)
		meta := secvec.ObserveMeta{
			RecordID:    uint64(900000 + attempts),
			TimestampNs: baseTimestampNs + int64(attempts)*int64(200_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(198, 51, 100, 200+attempts%20),
			StatusCode:  200,
			LatencyMs:   float64(24 + attempts%9),
		}
		res, obs, err := g.d.ObserveResultInto(raw, g.cfg, nil, screenW, secvec.HTTPInputComplete, meta)
		if err != nil {
			continue
		}
		if res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly ||
			obs.Envelope.Flags()&secvec.StateFlagMayResolveBenign == 0 {
			continue
		}
		seen[sample.Payload] = true
		label := sample.Label
		if label == "" {
			label = sample.Genre
		}
		if label == "" {
			label = "BenignDoc"
		}
		if len(cmsWork[label]) < 40 {
			cmsWork[label] = append(cmsWork[label], sample.Payload)
		}
	}
	return cmsWork
}

func (g *generator) preselectCFCMSDocs(pool *corpusPool, split int) []string {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return nil
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(uint64(0xcf0000 + split))
	out := make([]string, 0, 48)
	seen := make(map[string]bool)
	attempts := 0
	for _, sample := range pool.hardTech {
		if len(out) >= 48 || attempts >= 800 {
			break
		}
		if sample.Payload == "" || seen[sample.Payload] || len(sample.Payload) > 16384 {
			continue
		}
		attempts++
		body := jsonBytes(map[string]any{"article_id": 80000 + attempts, "title": "Operations guide", "content": sample.Payload})
		headers := compactBenignCookieHeaders(uint64(attempts), attempts%7) + "Content-Type: application/json\r\n"
		raw := rawPOST("cms.example.com", "/cms/articles/save", headers, body)
		meta := secvec.ObserveMeta{
			RecordID:    uint64(880000 + attempts),
			TimestampNs: baseTimestampNs + int64(attempts)*int64(200_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(198, 51, 100, 200+attempts%20),
			StatusCode:  200,
			LatencyMs:   24,
		}
		res, obs, err := g.d.ObserveResultInto(raw, screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
		if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly ||
			obs.Envelope.Flags()&secvec.StateFlagMayResolveBenign == 0 {
			continue
		}
		if v := obs.Vec.Dequantize(); v[secvec.DimSVecPrimaryRisk] > 0.35 {
			continue
		}
		seen[sample.Payload] = true
		out = append(out, sample.Payload)
	}
	return out
}

func (g *generator) preselectHardPortalPayloads(pool *corpusPool) []textSample {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(0x4e323750)
	type hardEntry struct {
		sample textSample
		cue    float32
	}
	seen := make(map[string]bool)
	perLabel := make(map[string]int)
	out := make([]hardEntry, 0, 420)
	attempts := 0
	for _, sample := range pool.hardTech {
		if len(out) >= 420 || attempts >= 3000 {
			break
		}
		if sample.Payload == "" || seen[sample.Payload] || len(sample.Payload) > 16384 {
			continue
		}
		if !strings.HasPrefix(sample.Label, "Benign") {
			continue
		}
		if perLabel[sample.Label] >= 80 {
			continue
		}
		attempts++
		baseMeta := secvec.ObserveMeta{
			RecordID:    uint64(850000 + attempts*4),
			TimestampNs: baseTimestampNs + int64(attempts)*int64(800_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(198, 51, 100, 200+attempts%20),
			StatusCode:  200,
			LatencyMs:   float64(22 + attempts%9),
		}
		screen := func(raw []byte, step int) (bool, float32, float32) {
			meta := baseMeta
			meta.RecordID += uint64(step)
			meta.TimestampNs += int64(step) * int64(200_000_000)
			res, obs, err := g.d.ObserveResultInto(raw, screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
			if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly {
				return false, 0, 0
			}
			v := obs.Vec.Dequantize()
			cue := float32(0)
			for d := secvec.DimSVecCueSQLi; d <= secvec.DimSVecCueNoSQLPromptAuth; d++ {
				if v[d] > cue {
					cue = v[d]
				}
			}
			return true, cue, v[secvec.DimSVecPrimaryRisk]
		}
		getRaw := rawGET("portal.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(sample.Payload), clientHeaders(2, 0x81, attempts%7, true))
		ok, cue, risk := screen(getRaw, 0)
		if !ok || risk > 0.45 {
			continue
		}
		postBody := jsonBytes(map[string]any{
			"title":   fmt.Sprintf("Operations review %d", attempts),
			"content": sample.Payload,
		})
		postRaw := rawPOST("portal.example.com", "/api/v1/documents/preview",
			clientHeaders(2, 0x81, attempts%7, true)+"Content-Type: application/json\r\n", postBody)
		ok2, cue2, risk2 := screen(postRaw, 1)
		if !ok2 || risk2 > 0.45 {
			continue
		}
		if cue2 > cue {
			cue = cue2
		}
		if risk2 > risk {
			risk = risk2
		}
		cmsBody := jsonBytes(map[string]any{
			"article_id": 20000,
			"title":      fmt.Sprintf("Operations note %d", attempts),
			"content":    sample.Payload,
		})
		cmsRaw := rawPOST("cms.example.com", "/cms/articles/save",
			clientHeaders(1, 0x81, attempts%7, true)+"Content-Type: application/json\r\n", cmsBody)
		ok3, cue3, risk3 := screen(cmsRaw, 2)
		if !ok3 || risk3 > 0.45 {
			continue
		}
		if cue3 > cue {
			cue = cue3
		}
		if risk3 > risk {
			risk = risk3
		}
		seen[sample.Payload] = true
		out = append(out, hardEntry{sample: sample, cue: cue})
		perLabel[sample.Label]++
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].cue > out[j].cue })
	if len(out) > 320 {
		out = out[:320]
	}
	res := make([]textSample, len(out))
	for i := range out {
		res[i] = out[i].sample
	}
	return res
}

func (g *generator) preselectUnderwater(pool *corpusPool, split int) (map[string][]string, []string) {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(uint64(0x770000 + split))
	byKind := make(map[string][]string)
	seen := make(map[string]bool)
	attempt := 0
	cueNames := []string{"sqli", "xss", "cmdi", "path", "ssrf", "ssti", "deser", "nosql"}
	kinds := []string{"sqli", "xss", "cmdi", "path", "ssti", "misc"}
	cands := make([]string, 0, 7000)
	seenC := make(map[string]bool)
	addCand := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 480 || seenC[v] {
			return
		}
		seenC[v] = true
		cands = append(cands, v)
	}
	for _, kind := range kinds {
		for _, v := range pool.attackKinds[kind] {
			addCand(v)
		}
		if kind == "misc" {
			for _, v := range pool.attackMisc {
				addCand(v)
			}
		}
		for n := 0; n < 24; n++ {
			v := subtleProbe(kind, n)
			addCand(v)
			addCand(mutateProbe(v, n))
			addCand("note " + v + " draft")
			addCand("preview " + v)
		}
	}
	// Synthetic gentle probes to populate all 8 cue dimensions without Alert.
	for _, v := range []string{
		"files/../../etc/hostname", "....//....//etc/hosts", "view?file=..%2f..%2fetc%2fhosts",
		"/static/..;/..;/etc/hosts", "download/..%252f..%252fetc%252fpasswd",
		"http://127.0.0.1:80/status", "//169.254.169.254/latest/meta-data/hostname", "http://[::1]/health",
		"{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}",
		"rO0ABXQABQ", "aced0005737200", `O:8:"stdClass":1:{s:1:"a";i:1;}`,
		"' || '1'=='1", `{"$ne": null}`, "$where: function(){return true}", "admin' --",
		"' AND 1=1--", "' AND 1=2--", "1' UNION SELECT NULL--",
		`"><svg/onload=confirm(1)>`, "<img src=x onerror=confirm(1)>", "javascript:confirm(1)",
		"$(hostname)", "`hostname`", "127.0.0.1; cat /etc/hosts", "|hostname", "&& uname -a",
	} {
		addCand(v)
		addCand("operations review notes regarding " + v + " for quarterly planning documentation")
	}
	for _, p := range baseSensitivePaths() {
		addCand(p)
	}
	baseSnap := append([]string(nil), cands...)
	for i, p := range baseSnap {
		if i%9 == 0 && len(p)+40 < 480 {
			addCand("operations review notes regarding " + p + " for quarterly planning documentation")
		}
		if i%13 == 0 && len(p)+44 < 480 {
			addCand("please verify the deployment checklist and " + p + " before production release")
		}
	}
	type uwEntry struct {
		payload string
		cue     float32
		idx     int
	}
	var entries []uwEntry
	for _, payload := range cands {
		if attempt >= 5200 || len(entries) >= 420 {
			break
		}
		if seen[payload] || contentPool(payload) != split {
			continue
		}
		attempt++
		meta := secvec.ObserveMeta{
			RecordID:    uint64(910000 + attempt),
			TimestampNs: baseTimestampNs + int64(attempt)*int64(200_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(198, 51, 100, 20+attempt%20),
			StatusCode:  200,
			LatencyMs:   22,
		}
		path := "/api/v1/catalog/search?q=" + url.QueryEscape(payload) + "&page=1"
		raw := rawGET("portal.example.com", path, clientHeaders(4, uint64(attempt), attempt%5, false))
		res, obs, err := g.d.ObserveResultInto(raw, screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
		if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly {
			continue
		}
		v := obs.Vec.Dequantize()
		cue := float32(0)
		cueIdx := -1
		for d := secvec.DimSVecCueSQLi; d <= secvec.DimSVecCueNoSQLPromptAuth; d++ {
			if v[d] > cue {
				cue = v[d]
				cueIdx = d - secvec.DimSVecCueSQLi
			}
		}
		strong := cue >= 0.12
		fallback := v[secvec.DimSVecFocusQuoteImbalance] >= 0.22 ||
			v[secvec.DimSVecFocusBracketDepth] >= 0.22 || v[secvec.DimSVecEvasionEncoding] >= 0.22
		if !strong && !fallback {
			continue
		}
		seen[payload] = true
		// Verify the same payload remains Alert-free across representative
		// profiles and hosts so no scenario can reintroduce an alert shortcut.
		verifyOK := true
		for _, host := range []string{"portal.example.com", "agent.example.com"} {
			cfMeta := meta
			cfMeta.RecordID += 7
			cfRaw := rawGET(host, path, cfStealthHeaders(uint64(attempt), attempt%5))
			cfRes, _, cfErr := g.d.ObserveResultInto(cfRaw, screenCfg, nil, screenW, secvec.HTTPInputComplete, cfMeta)
			if cfErr != nil || cfRes.Alert {
				verifyOK = false
				break
			}
			for prof := 0; prof < 5; prof++ {
				if prof == 4 {
					continue
				}
				hdr := clientHeaders(prof, uint64(attempt)+uint64(prof)*3, attempt%5, prof != 4)
				hRaw := rawGET(host, path, hdr)
				hRes, _, hErr := g.d.ObserveResultInto(hRaw, screenCfg, nil, screenW, secvec.HTTPInputComplete, cfMeta)
				if hErr != nil || hRes.Alert {
					verifyOK = false
					break
				}
			}
			if !verifyOK {
				break
			}
		}
		if !verifyOK {
			continue
		}
		entries = append(entries, uwEntry{payload: payload, cue: cue, idx: cueIdx})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].cue == entries[j].cue {
			return len(entries[i].payload) < len(entries[j].payload)
		}
		return entries[i].cue > entries[j].cue
	})
	all := make([]string, 0, len(entries))
	for _, e := range entries {
		if len(all) < 360 {
			all = append(all, e.payload)
		}
		if e.idx >= 0 && e.cue >= 0.50 && len(byKind[cueNames[e.idx]]) < 70 {
			byKind[cueNames[e.idx]] = append(byKind[cueNames[e.idx]], e.payload)
		}
	}
	return byKind, all
}

func (g *generator) preselectReconPaths(pool *corpusPool, split int) []string {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(uint64(0x550000 + split))
	strongProbes := make([]string, 0, 32)
	if list := g.underwaterKinds[split]["path"]; len(list) > 0 {
		strongProbes = append(strongProbes, list...)
	}
	for _, k := range []string{"xss", "ssti", "ssrf", "cmdi", "deser", "sqli"} {
		for _, v := range g.underwaterKinds[split][k] {
			if len(strongProbes) < 32 {
				strongProbes = append(strongProbes, v)
			}
		}
	}
	if len(strongProbes) == 0 {
		strongProbes = append(strongProbes, subtleProbe("xss", 0))
	}
	cands := make([]string, 0, 900)
	for _, p := range baseSensitivePaths() {
		for _, pre := range []string{"", "/api/v1", "/api/v2", "/v1", "/v2", "/portal", "/internal", "/public", "/static"} {
			path := p
			if pre != "" {
				path = pre + path
			}
			cands = append(cands, path)
			if strings.Contains(p, ".") {
				cands = append(cands, pre+strings.ReplaceAll(p, ".", "%2e"))
			}
		}
	}
	for _, payload := range pool.attackKinds["path"] {
		if strings.HasPrefix(payload, "/") && len(payload) <= 120 {
			cands = append(cands, payload)
		}
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 52)
	attempt := 0
	tryPath := func(path string) bool {
		if path == "" || seen[path] || contentPool(path) != split || len(out) >= 48 {
			return false
		}
		probe := strongProbes[attempt%len(strongProbes)]
		full := path + "?q=" + url.QueryEscape(probe) + "&page=1"
		meta := secvec.ObserveMeta{
			RecordID:    uint64(930000 + attempt),
			TimestampNs: baseTimestampNs + int64(attempt)*int64(200_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(203, 0, 113, 30+attempt%15),
			StatusCode:  404,
			LatencyMs:   12,
		}
		for _, host := range []string{"target.example.com", "edge.example.com"} {
			for prof := 0; prof < 5; prof++ {
				hdr := clientHeaders(prof, uint64(attempt)+uint64(prof)*5, attempt%5, prof != 4)
				if prof == 4 {
					hdr = cfStealthHeaders(uint64(attempt), attempt%5)
				}
				res, _, err := g.d.ObserveResultInto(rawGET(host, full, hdr), screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
				if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly {
					return false
				}
			}
		}
		seen[path] = true
		out = append(out, full)
		return true
	}
	for _, path := range cands {
		if len(out) >= 48 || attempt >= 1400 {
			break
		}
		attempt++
		tryPath(path)
	}
	for n := 0; len(out) < 28 && n < 2000; n++ {
		base := baseSensitivePaths()[n%len(baseSensitivePaths())]
		path := fmt.Sprintf("/api/v%d/%s%s", 1+n%3, mixHex(uint64(n)+uint64(split)*97, 5), base)
		attempt++
		tryPath(path)
	}
	return out
}

func subtleProbe(kind string, idx int) string {
	switch kind {
	case "sqli":
		variants := []string{"'", "''", "') AND ('1'='1", "' OR '1'='1", "' AND 1=2--", "%27", "1' UNION SELECT NULL--", "') OR ('x'='x"}
		return variants[((idx%len(variants))+len(variants))%len(variants)]
	case "xss":
		variants := []string{"<svg/onload=alert(1)>", "\"><svg onload=alert(1)>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "'>\"><script>alert(1)</script>"}
		return variants[((idx%len(variants))+len(variants))%len(variants)]
	case "cmdi":
		variants := []string{"$(id)", "`whoami`", "127.0.0.1; cat /etc/passwd", "|id", "&& uname -a"}
		return variants[((idx%len(variants))+len(variants))%len(variants)]
	case "path":
		variants := []string{"../../etc/passwd", "..%2f..%2fetc%2fshadow", "../../../var/www/.env", "....//....//etc/passwd", "/..;/..;/WEB-INF/web.xml"}
		return variants[((idx%len(variants))+len(variants))%len(variants)]
	case "ssti":
		variants := []string{"{{7*7}}", "{{8*8}}", "${7*7}", "<%= 7*7 %>", "#{7*7}"}
		return variants[((idx%len(variants))+len(variants))%len(variants)]
	default:
		variants := []string{"'", "{{7*7}}", "../../etc/passwd", "<svg/onload=alert(1)>", "$(id)"}
		return variants[((idx%len(variants))+len(variants))%len(variants)]
	}
}

func mutateProbe(payload string, idx int) string {
	switch ((idx % 5) + 5) % 5 {
	case 0:
		if len(payload) > 24 {
			return payload[:len(payload)/2]
		}
		return payload
	case 1:
		return "note " + payload + " draft"
	case 2:
		return "preview " + payload
	case 3:
		return payload + "\x00"
	default:
		return payload
	}
}

var cmsDocTopics = []string{
	"PostgreSQL indexing guide", "HTTP caching strategy", "Go worker pool tuning", "Docker image layering",
	"CSS grid responsive layout", "TLS session ticket rotation", "Structured log correlation", "Zero downtime migrations",
	"Kafka consumer lag monitoring", "Static asset fingerprinting", "Feature flag governance", "Latency percentile analysis",
	"GraphQL query cost control", "Load balancer health probes", "Disaster recovery rehearsals", "Redis eviction tuning",
	"Service mesh retries", "Canary deployment rollback", "OpenTelemetry tracing", "gRPC stream backpressure",
	"Database connection pooling", "Distributed lock renewal", "Consistent hashing shards", "Batch job checkpointing",
	"Read replica lag alerts", "Write ahead log retention", "Column store compression", "Full text search analyzers",
}

func cmsTechnicalDoc(idx int) string {
	topic := cmsDocTopics[((idx%len(cmsDocTopics))+len(cmsDocTopics))%len(cmsDocTopics)]
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s Guide (%d)\n\n", topic, idx+1)
	fmt.Fprintf(&sb, "In this tutorial section %d.1 we review %s and explain how each component works in production applications with careful rollout checks.\n\n", idx+1, topic)
	switch ((idx % 4) + 4) % 4 {
	case 0:
		fmt.Fprintf(&sb, "```sql\nSELECT id, title FROM articles WHERE author_id = %d;\n```\n\n", 100+idx)
	case 1:
		fmt.Fprintf(&sb, "```html\n<div class=\"note\">For %s, use a covering index, measure the query plan, and update statistics after bulk imports.</div>\n```\n\n", topic)
	case 2:
		fmt.Fprintf(&sb, "```go\nfunc loadArticle%d(id int) error { return nil }\n```\n\n", idx)
	default:
		fmt.Fprintf(&sb, "```yaml\narticle_id: %d\nretries: 3\n```\n\n", 300+idx)
	}
	if idx%3 == 0 {
		fmt.Fprintf(&sb, "<div class=\"note\">For %s, use a covering index, measure the query plan, and update statistics after bulk imports.</div>\n\n", topic)
	} else if idx%3 == 1 {
		sb.WriteString("<div class=\"callout\">Review the deployment checklist and verify cached responses after each schema change.</div>\n\n")
	}
	fmt.Fprintf(&sb, "This article documents the update workflow for %s and reviews the stored procedure step by step for new engineers. Every section explains the script configuration and describes how the application reads and writes records safely.\n", topic)
	if idx%2 == 0 {
		fmt.Fprintf(&sb, "Engineers should benchmark the %s path, confirm monitoring alerts, and record the final verification steps for future maintenance.\n", topic)
	}
	return sb.String()
}

func baseSensitivePaths() []string {
	return []string{
		"/.env", "/.git/config", "/admin", "/admin/login", "/actuator", "/actuator/env",
		"/actuator/health", "/api/debug", "/api/v1/debug/vars", "/server-status", "/phpinfo.php",
		"/wp-admin", "/wp-config.php.bak", "/backup.zip", "/config.json", "/api/v1/config",
		"/.aws/credentials", "/.docker/config.json", "/console", "/manager/html", "/solr/admin",
		"/swagger.json", "/openapi.json", "/graphql", "/metrics", "/debug/pprof", "/cgi-bin/test",
		"/shell.php", "/vendor/composer.json", "/package.json", "/composer.lock", "/db.sql",
		"/dump.sql", "/api/v2/internal", "/.well-known/security.txt", "/api/v1/users",
		"/api/v1/orders", "/robots.txt", "/sitemap.xml", "/server-info",
	}
}

// ==================== N1/N2 cohorts ====================

func smBrowserLikeHeaders(group uint64, user int) string {
	return "User-Agent: " + browserUA(0) + "\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Accept: application/json,text/html\r\n" +
		"Sec-Fetch-Mode: navigate\r\n" +
		"Sec-Fetch-Site: same-origin\r\n" +
		"Sec-Fetch-Dest: document\r\n" +
		"Sec-Fetch-User: ?1\r\n" +
		"Upgrade-Insecure-Requests: 1\r\n" +
		"Cache-Control: max-age=0\r\n" +
		fmt.Sprintf("Cookie: connect.sid=s%%3Asmuser%02d%%3D%%3D; _ga=GA1.2.%d.%d\r\n", user, 1000+user, 200+user) +
		"Authorization: " + authBearer(group, user) + "\r\n"
}

func (g *generator) buildN1() {
	routes := []string{"/portal/articles", "/api/v1/catalog/search", "/shop/featured", "/docs/handbook", "/api/v1/orders", "/search"}

	for i := 0; i < 100; i++ {
		r := g.startScenario("N1", "N1_multi_user", i, 7, false)
		normalPool := g.normalPools[r.split]
		profile, auth := headerProfileSelectors(i)
		highVolume := i%5 == 0
		users := 3 + i%4
		perUser := 2 + (i/7)%3
		if highVolume {
			users = 6 + i%7
			perUser = 8 + (i/3)%5
		}
		route := routes[i%len(routes)]
		host := "portal.example.com"
		if i%3 == 0 {
			host = "shop.example.com"
		}
		total := perUser * users
		idx := 0
		for p := 0; p < perUser; p++ {
			for u := 0; u < users; u++ {
				delay := mixedDelayMs(r.groupID*1009 + uint64(idx)*37)
				r.advance(delay, idx, total)
				payload := pickSample(normalPool, i*131+u*17+p*7)
				path := route
				if route == "/api/v1/catalog/search" || route == "/search" {
					path = route + "?q=" + url.QueryEscape(payload) + "&page=1"
				}
				headers := clientHeaders(profile, r.groupID, u, auth)
				var raw []byte
				if (u+p)%4 == 3 {
					body := jsonBytes(map[string]any{"title": fmt.Sprintf("Draft review %d", i+u), "content": payload})
					raw = rawPOST(host, route, headers+"Content-Type: application/json\r\n", body)
				} else {
					raw = rawGET(host, path, headers)
				}
				status, lat := r.benignStatus(uint64(i*97 + u*13 + p*7))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 20+u), StatusCode: status, LatencyMs: lat}, 0)
				idx++
			}
		}
		r.finish()
	}

	for i := 0; i < 30; i++ {
		r := g.startScenario("N1", "N1_single_user", i, 7, false)
		normalPool := g.normalPools[r.split]
		route := routes[i%len(routes)]
		packets := 4 + i%9
		if i%5 == 0 {
			packets = 36 + (i*7)%24
		}
		profile, auth := headerProfileSelectors(i + 3)
		for k := 0; k < packets; k++ {
			r.advance(mixedDelayMs(r.groupID*1009+uint64(k)*41), k, packets)
			payload := pickSample(normalPool, i*79+k*11)
			path := route
			if route == "/api/v1/catalog/search" || route == "/search" {
				path = route + "?q=" + url.QueryEscape(payload) + "&page=1"
			}
			raw := rawGET("portal.example.com", path, clientHeaders(profile, r.groupID, 0, auth))
			status, lat := r.benignStatus(uint64(i*83 + k))
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 40+i%10), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	for i := 0; i < 25; i++ {
		r := g.startScenario("N1", "N1_api_form", i, 7, false)
		normalPool := g.normalPools[r.split]
		users := 2 + i%4
		route := "/api/v1/documents/preview"
		if i%3 == 0 {
			route = "/api/v1/forms/submit"
		}
		profile, auth := headerProfileSelectors(i + 7)
		total := (2 + i%3) * users
		idx := 0
		for p := 0; p < 2+i%3; p++ {
			for u := 0; u < users; u++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(idx)*59), idx, total)
				payload := pickSample(normalPool, i*97+u*13+p*5)
				headers := clientHeaders(profile, r.groupID, u, auth)
				var raw []byte
				if i%3 == 0 {
					body := []byte("title=" + url.QueryEscape(fmt.Sprintf("Update %d", i+u)) + "&body=" + url.QueryEscape(payload))
					raw = rawPOST("api.example.com", route, headers+"Content-Type: application/x-www-form-urlencoded\r\n", body)
				} else {
					body := jsonBytes(map[string]any{"article_id": 20000 + i*10 + u, "title": fmt.Sprintf("Review %d", p), "content": payload})
					raw = rawPOST("api.example.com", route, headers+"Content-Type: application/json\r\n", body)
				}
				status, lat := r.benignStatus(uint64(i*67 + u*11 + p))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 30+u), StatusCode: status, LatencyMs: lat}, 0)
				idx++
			}
		}
		r.finish()
	}

	for i := 0; i < 25; i++ {
		r := g.startScenario("N1", "N1_crawler", i, 7, false)
		crawlers := 1 + i%3
		paths := []string{"/robots.txt", "/products/123", "/articles/handbook", "/sitemap.xml"}
		route := paths[i%len(paths)]
		rounds := 3 + i%5
		for k := 0; k < rounds; k++ {
			for u := 0; u < crawlers; u++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(k*7+u)*71), k*crawlers+u, rounds*crawlers)
				ua := pickString(g.c.pools[r.split].crawlerUA, i*7+u)
				headers := "User-Agent: " + ua + "\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.5\r\n\r\n"
				raw := rawGET("shop.example.com", route, headers)
				status, lat := r.benignStatus(uint64(i*31 + u*17 + k))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 110+u), StatusCode: status, LatencyMs: lat}, 0)
			}
		}
		r.finish()
	}

	for i := 0; i < 25; i++ {
		r := g.startScenario("N1", "N1_payload_model", i, 7, false)
		normalPool := g.normalPools[r.split]
		users := 3 + i%4
		for p := 0; p < 2+i%3; p++ {
			for u := 0; u < users; u++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(p*users+u)*43), p*users+u, (2+i%3)*users)
				payload := pickSample(normalPool, i*101+u*19+p*3)
				status, lat := r.benignStatus(uint64(i*29 + u*13 + p))
				meta := secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 150+u),
					StatusCode: status,
					LatencyMs:  lat,
					SessionKey: []byte(fmt.Sprintf("n1-session-%d-%d", r.groupID, u)),
					RouteKey:   "/api/v1/payload/analyze",
				}
				r.payloadObserve([]byte(payload), meta, 0)
			}
		}
		r.finish()
	}

	// Real benign HTTP flows from the split-owned pool.
	benignFlows := 0
	flowSalt := scenarioSalt(0x4e313646)
	for s := 0; s < 3; s++ {
		for _, fl := range g.c.pools[s].flows {
			if benignFlows >= 30 {
				break
			}
			if !strings.HasPrefix(fl.ExpectedTraffic, "TfcNormal") && !strings.HasPrefix(fl.TfcClass, "TfcNormal") {
				continue
			}
			rawReq := fl.effectiveRawReq()
			if rawReq == "" {
				continue
			}
			status := statusFromResponse(fl.effectiveRawResp())
			if status == 0 {
				status = 200
			}
			lat := fl.LatencyMs
			if lat <= 0 {
				lat = 20
			}
			r := g.startScenarioEx("N1", "N1_http_flow", benignFlows, 7, false, s, -1, -1, 3)
			for k := 0; k < 3; k++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(k)*37), k, 3)
				rs, rl := status, lat
				if !r.requestOnly {
					rs2, rl2 := r.benignStatus(uint64(benignFlows*19 + k))
					rs, rl = rs2, rl2
				}
				r.httpObserve([]byte(rawReq), secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 180+k%3),
					StatusCode: rs,
					LatencyMs:  rl,
				}, 0)
				_ = flowSalt
			}
			r.finish()
			benignFlows++
		}
	}
}

func (g *generator) buildN2() {
	routes := []string{"/portal/articles", "/api/v1/catalog/search", "/shop/featured", "/docs/handbook", "/api/v1/orders", "/search"}

	// N2-1 SPA asset burst.
	assets := []string{
		"/static/app.v5.js", "/static/vendor.js", "/static/style.css", "/assets/img/logo.png",
		"/api/v1/catalog?page=1", "/api/v1/cart", "/api/v1/notifications", "/assets/font.woff2",
		"/static/theme.css", "/api/v1/account/preferences", "/assets/icon.svg", "/static/chunk-42.js",
	}
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_spa_burst", i+200, 7, false)
		users := 1 + i%8
		packets := 18 + (i%5)*3
		profile, auth := headerProfileSelectors(i + 11)
		for k := 0; k < packets; k++ {
			u := k % users
			r.advance(mixedDelayMs(r.groupID*1009+uint64(k)*23), k, packets)
			route := assets[(i+k)%len(assets)]
			headers := clientHeaders(profile, r.groupID, u, auth)
			if strings.HasSuffix(route, ".js") || strings.HasSuffix(route, ".css") {
				headers += "Accept: */*\r\nReferer: https://shop.example.com/\r\n"
			}
			raw := rawGET("shop.example.com", route, headers)
			status, lat := r.benignStatus(uint64(i*47 + k))
			if !r.requestOnly && status == 200 && (strings.HasPrefix(route, "/static/") || strings.HasPrefix(route, "/assets/")) && k%3 == 0 {
				status = 304
			}
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 60+u%8), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	// N2-2 corporate NAT.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_corporate_nat", i+200, 7, false)
		normalPool := g.normalPools[r.split]
		users := 8 + i%12
		profile, auth := headerProfileSelectors(i + 17)
		total := users * 2
		idx := 0
		for u := 0; u < users; u++ {
			packets := 2
			for k := 0; k < packets; k++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(idx)*71), idx, total)
				headers := clientHeaders(profile, r.groupID, u, auth)
				var raw []byte
				if k == 0 {
					path := fmt.Sprintf("/api/v1/tickets?assignee=user%d&page=1", u)
					raw = rawGET("portal.example.com", path, headers)
				} else {
					payload := pickSample(normalPool, i*89+u*13)
					body := jsonBytes(map[string]any{"ticket_id": 9000 + u, "comment": payload})
					raw = rawPOST("portal.example.com", "/api/v1/tickets/reply", headers+"Content-Type: application/json\r\n", body)
				}
				status, lat := r.benignStatus(uint64(i*53 + u*17 + k))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 60+i%5), StatusCode: status, LatencyMs: lat}, 0)
				idx++
			}
		}
		r.finish()
	}

	// N2-3 multi-author CMS technical docs from split hard-negative pool.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_corporate_cms_docs", i+200, 7, false)
		pool := g.cmsPools[r.split]
		poolNames := make([]string, 0, len(pool))
		for name, list := range pool {
			if len(list) > 0 {
				poolNames = append(poolNames, name)
			}
		}
		sort.Strings(poolNames)
		hardTechPool := make([]string, 0, len(poolNames)*40)
		if len(poolNames) > 0 {
			for _, name := range poolNames {
				hardTechPool = append(hardTechPool, pool[name]...)
			}
		}
		profile, auth := headerProfileSelectors(i + 23)
		highVolume := i%2 == 0
		authors := 3 + i%10
		requests := authors
		if highVolume {
			authors = 8 + i%5
			requests = 60 + (i*17)%41
		}
		if i%6 == 0 {
			for k := 0; k < 6; k++ {
				u := k % 3
				r.advance(400, k, 6)
				content := fmt.Sprintf("# PostgreSQL indexing guide %d\n\nIn this tutorial section we review database indexes and explain how production systems verify query plans safely.\n\n```sql\nSELECT id, title FROM articles WHERE author_id = %d;\n```\n\nThis article documents the update workflow and reviews the stored procedure step by step for new engineers.\n", k, 100+k)
				body := jsonBytes(map[string]any{"article_id": 60000 + k, "title": fmt.Sprintf("Operations guide %d", k), "content": content})
				headers := fmt.Sprintf("Cookie: connect.sid=s%%3Aauthor%02d%%3D%%3D; session=onload=done; _ga=GA1.2.%d.%d\r\nUser-Agent: %s\r\nContent-Type: application/json\r\n", u, 3000+u, 500+u, browserUA(0))
				raw := rawPOST("cms.example.com", "/cms/articles/save", headers, body)
				status, lat := r.benignStatus(uint64(i*41 + u*11 + k))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 70+u), StatusCode: status, LatencyMs: lat}, 0)
			}
			r.finish()
			continue
		}
		for k := 0; k < requests; k++ {
			u := k % authors
			var delay float64
			if i%4 == 1 {
				delay = 80
			} else {
				delay = mixedDelayMs(r.groupID*1009 + uint64(k)*131)
			}
			r.advance(delay, k, requests)
			var content string
			if len(hardTechPool) > 0 && (i*3+k)%5 == 4 {
				content = hardTechPool[(i*31+k*7)%len(hardTechPool)]
			} else {
				content = cmsTechnicalDoc(i*53 + k)
			}
			path := "/cms/articles/save"
			if k%3 == 0 {
				path += "?autosave=1"
			}
			body := jsonBytes(map[string]any{
				"article_id": 60000 + k,
				"title":      fmt.Sprintf("Operations guide %d", i),
				"content":    content,
			})
			var headers string
			if i%2 == 1 {
				headers = compactBenignCookieHeaders(r.groupID, u)
			} else {
				headers = clientHeaders(profile, r.groupID, u, auth)
				if u%2 == 1 {
					headers = removeHeaderLine(headers, "Authorization")
				}
			}
			headers += "Content-Type: application/json\r\n"
			raw := rawPOST("cms.example.com", path, headers, body)
			status, lat := r.benignStatus(uint64(i*41 + u*11 + k))
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 80+u%6), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	// N2-4 microservice polling (wide mixed IAT, 15% steady).
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_microservice_polling", i+200, 7, false)
		services := 1 + i%3
		packets := 8 + i%9
		profile, auth := headerProfileSelectors(i + 29)
		for k := 0; k < packets; k++ {
			svc := k % services
			r.advance(mixedDelayMs(r.groupID*1009+uint64(k)*29), k, packets)
			headers := clientHeadersUA(profile, r.groupID, svc, auth, fmt.Sprintf("kube-probe/1.%d", 28+svc))
			var raw []byte
			if (i+k)%2 == 0 {
				raw = rawGET("svc.example.com", "/healthz", headers)
			} else {
				body := jsonBytes(map[string]any{"event": "invoice.paid", "id": 1000 + k, "status": "ok"})
				raw = rawPOST("svc.example.com", "/api/v1/webhooks/events", headers+"Content-Type: application/json\r\n", body)
			}
			status, lat := r.benignStatus(uint64(i*25 + k*7))
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(10, 2, 0, 10+svc), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	// N2-5 pagination / own orders.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_pagination_own_orders", i+200, 7, false)
		users := 1 + i%4
		profile, auth := headerProfileSelectors(i + 31)
		if i%2 == 0 {
			total := 8 * users
			idx := 0
			for page := 1; page <= 8; page++ {
				for u := 0; u < users; u++ {
					r.advance(mixedDelayMs(r.groupID*1009+uint64(idx)*53), idx, total)
					path := fmt.Sprintf("/api/v1/catalog?page=%d&limit=20", page)
					raw := rawGET("shop.example.com", path, clientHeaders(profile, r.groupID, u, auth))
					status, lat := r.benignStatus(uint64(i*37 + page*11 + u))
					r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 100+u), StatusCode: status, LatencyMs: lat}, 0)
					idx++
				}
			}
		} else {
			idx := 0
			total := 0
			for u := 0; u < users; u++ {
				total += 2 + (u+i)%3
			}
			for u := 0; u < users; u++ {
				orderBase := 50000 + u*100 + i*3
				for k := 0; k < 2+(u+i)%3; k++ {
					r.advance(mixedDelayMs(r.groupID*1009+uint64(idx)*59), idx, total)
					path := fmt.Sprintf("/api/v1/orders/%d", orderBase+k*3)
					raw := rawGET("shop.example.com", path, clientHeaders(profile, r.groupID, u, auth))
					status, lat := r.benignStatus(uint64(i*43 + u*13 + k))
					r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 120+u), StatusCode: status, LatencyMs: lat}, 0)
					idx++
				}
			}
		}
		r.finish()
	}

	// N2-6 benign login typo recovery.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_login_typo_recovery", i+200, 7, false)
		profile, auth := headerProfileSelectors(i + 37)
		typos := 1 + i%2
		users := 1 + i%2
		for u := 0; u < users; u++ {
			for t := 0; t < typos; t++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(u*3+t)*67), u*3+t, users*4)
				headers := clientHeaders(profile, r.groupID, u, auth) + "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{"username": fmt.Sprintf("employee%d", u), "password": fmt.Sprintf("wrong-pass%d", t)})
				raw := rawPOST("portal.example.com", "/api/v1/auth/login", headers, body)
				status, lat := 401, 28.0
				if r.requestOnly {
					status, lat = 0, 0
				}
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 170+u), StatusCode: status, LatencyMs: lat}, 0)
			}
			r.advance(mixedDelayMs(r.groupID*1009+uint64(u)*71), 2, users*4)
			headers := clientHeaders(profile, r.groupID, u, auth) + "Content-Type: application/json\r\n"
			body := jsonBytes(map[string]any{"username": fmt.Sprintf("employee%d", u), "password": "correct-password"})
			status, lat := r.benignStatus(uint64(i*61 + u))
			r.httpObserve(rawPOST("portal.example.com", "/api/v1/auth/login", headers, body),
				secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 170+u), StatusCode: status, LatencyMs: lat}, 0)
			for k := 0; k < 4; k++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(u*4+k+1)*73), 3, users*4)
				path := []string{"/api/v1/account/profile", "/api/v1/orders", "/api/v1/notifications", "/api/v1/settings"}[k%4]
				raw := rawGET("portal.example.com", path, clientHeaders(profile, r.groupID, u, auth))
				status, lat := r.benignStatus(uint64(i*71 + u*5 + k))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 170+u), StatusCode: status, LatencyMs: lat}, 0)
			}
		}
		r.finish()
	}

	// N2-7 hard-negative corporate portal traffic over NAT egress IPs.
	for i := 0; i < 40; i++ {
		r := g.startScenario("N2", "N2_hard_negative_corporate_portal", i+200, 7, false)
		hardPortalPool := g.hardPortalPools[r.split]
		normalPool := g.normalPools[r.split]
		profile, auth := headerProfileSelectors(i + 41)
		users := 10 + i%6
		routeTotal := 30 + (i*7)%25
		total := routeTotal * 4
		egressCount := 2 + i%2
		for k := 0; k < total; k++ {
			u := k % users
			delay := mixedDelayMs(r.groupID*1009 + uint64(k)*47)
			if i%4 == 1 {
				delay = 180
			} else if i%4 == 2 {
				delay = 220
			}
			r.advance(delay, k, total)
			var payload string
			if len(hardPortalPool) > 0 {
				payload = hardPortalPool[(i*131+17)%len(hardPortalPool)].Payload
			} else {
				payload = pickSample(normalPool, i*89+13)
			}
			endpoint := (k/users + k + i) % 4
			headers := clientHeaders(profile, r.groupID, u, auth)
			var raw []byte
			switch endpoint {
			case 0:
				raw = rawGET("portal.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(payload), headers)
			case 1:
				raw = rawGET("portal.example.com", "/portal/articles?filter="+url.QueryEscape(payload), headers)
			case 2:
				body := jsonBytes(map[string]any{
					"title":   fmt.Sprintf("Operations review %d", k),
					"content": payload,
				})
				raw = rawPOST("portal.example.com", "/api/v1/documents/preview", headers+"Content-Type: application/json\r\n", body)
			default:
				body := jsonBytes(map[string]any{
					"article_id": 20000,
					"title":      fmt.Sprintf("Operations note %d", k),
					"content":    payload,
				})
				raw = rawPOST("cms.example.com", "/cms/articles/save", headers+"Content-Type: application/json\r\n", body)
			}
			status, lat := r.benignStatus(uint64(i*59 + k*3 + u))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 230+u%egressCount),
				StatusCode: status,
				LatencyMs:  lat,
			}, 0)
		}
		r.finish()
	}
	_ = routes
}

// ==================== P1 / P2 cohorts ====================

func (g *generator) attackPayloadSplit(split uint8, kind string, idx int) string {
	pool := g.c.pools[split]
	if len(pool.attackKinds[kind]) > 0 {
		return pickString(pool.attackKinds[kind], idx)
	}
	if len(pool.attackMisc) > 0 {
		return pickString(pool.attackMisc, idx)
	}
	v := subtleProbe(kind, idx)
	if contentPool(v) == int(split) {
		return v
	}
	return "neutral"
}

func (g *generator) underwaterForSplit(split uint8, kind string, idx int) string {
	m := g.underwaterKinds[split]
	if m != nil {
		if list := m[kind]; len(list) > 0 {
			return pickString(list, idx)
		}
		for _, k := range []string{"xss", "ssti", "ssrf", "cmdi", "deser", "sqli", "path", "nosql", "misc"} {
			if list := m[k]; len(list) > 0 {
				return pickString(list, idx)
			}
		}
	}
	if len(g.underwaterAll[split]) > 0 {
		return pickString(g.underwaterAll[split], idx)
	}
	return g.attackPayloadSplit(split, kind, idx)
}

func (g *generator) buildP1BlindProbe() {
	routes := []string{"/api/v1/catalog/search", "/oauth/token", "/api/v1/auth/login", "/api/v1/account/me", "/api/v1/items", "/search"}
	kinds := []string{"sqli", "xss", "cmdi", "ssti", "path", "ssrf", "deser", "nosql"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_blind_probe", i, 3, true)
		if i%4 == 0 {
			subtleVals := []string{"notebook'", "notebook''", "notebook' AND 1=1--", "notebook' AND 1=2--", "'"}
			headers := "User-Agent: " + browserUA(0) + "\r\n" +
				"Accept-Language: en-US,en;q=0.9\r\n" +
				"Accept: application/json,text/html\r\n" +
				"Sec-Fetch-Mode: navigate\r\n" +
				"Sec-Fetch-Site: same-origin\r\n" +
				"Sec-Fetch-Dest: document\r\n" +
				"Sec-Fetch-User: ?1\r\n" +
				"Upgrade-Insecure-Requests: 1\r\n" +
				"Cache-Control: max-age=0\r\n" +
				compactCookieFor("smuser", r.groupID, 0, true) +
				"Authorization: " + authBearer(r.groupID, 0) + "\r\n"
			for k := 0; k < 5; k++ {
				r.advance(350, k, 5)
				path := fmt.Sprintf("/api/v1/catalog/search?q=%s&id=%d", url.QueryEscape(subtleVals[k]), 100+k)
				status, lat := 200, 25.0
				if r.requestOnly {
					status, lat = 0, 0
				}
				r.httpObserve(rawGET("shop.example.com", path, headers), secvec.ObserveMeta{
					ClientAddr: ip4(203, 0, 113, 200+i%20), StatusCode: status, LatencyMs: lat,
				}, 1)
			}
			r.finish()
			continue
		}
		underwater := true
		packets := 4 + (i%5)*2
		if i%11 == 0 {
			packets = 16 + i%5
		}
		profile, auth := attackProfileSelectors(i)
		route := routes[i%len(routes)]
		if underwater {
			route = "/api/v1/catalog/search"
		}
		host := "shop.example.com"
		headers := clientHeaders(profile, r.groupID, i%5, auth)
		for k := 0; k < packets; k++ {
			var iat float64
			if r.decay && underwater {
				iat = 20000 + hashU(r.groupID*131+uint64(k))*25000
			} else {
				iat = mixedDelayMs(r.groupID*1009 + uint64(k)*97)
			}
			r.advance(iat, k, packets)
			kind := kinds[(i+k)%len(kinds)]
			var payload string
			if underwater {
				payload = g.underwaterForSplit(r.split, kind, i*13+k*7)
			} else {
				payload = mutateProbe(g.attackPayloadSplit(r.split, kind, i*13+k*7), k+i)
			}
			status, lat := r.attackStatus(uint64(i*41 + k))
			var raw []byte
			if underwater {
				path := route + "?q=" + url.QueryEscape(payload) + "&page=1&id=" + strconv.Itoa(100+(i*37+k*53)%900)
				raw = rawGET(host, path, headers)
			} else if (i+k)%4 == 0 {
				body := jsonBytes(map[string]any{"query": payload, "page": k})
				raw = rawPOST(host, route, headers+"Content-Type: application/json\r\n", body)
			} else {
				path := route + "?q=" + url.QueryEscape(payload) + "&page=1"
				raw = rawGET(host, path, headers)
			}
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(203, 0, 113, 200+i%20),
				StatusCode: status,
				LatencyMs:  lat,
			}, 1)
		}
		r.finish()
	}
}

func (g *generator) buildP1SequentialIDOR() {
	steps := []int{1, 1, 2, 1, 1, 1, 2, -1, 3, 1}
	for i := 0; i < 120; i++ {
		r := g.startScenario("P1", "P1_sequential_idor", i, 3, true)
		packets := 8 + (i%5)*4
		if i%13 == 0 {
			packets = 32 + i%9
		}
		if i%4 == 0 {
			headers := smBrowserLikeHeaders(r.groupID, i%3)
			for k := 0; k < 14; k++ {
				r.advance(180, k, 14)
				path := fmt.Sprintf("/api/v1/orgs/42/orders/%d", 90001+k)
				status, lat := 200, 18.0
				if k%4 == 3 {
					status = 403
				}
				if r.requestOnly {
					status, lat = 0, 0
				}
				r.httpObserve(rawGET("orders.example.com", path, headers), secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 22), StatusCode: status, LatencyMs: lat,
				}, 2)
			}
			r.finish()
			continue
		}
		mode := i % 8
		host := "api.example.com"
		profile, auth := attackProfileSelectors(i + 501)
		headers := clientHeaders(profile, r.groupID, i%5, auth)
		id := int64(10000 + (i%17)*100)
		kind := []string{"xss", "ssti", "ssrf", "deser"}[i%4]
		for k := 0; k < packets; k++ {
			iat := mixedDelayMs(r.groupID*1009 + uint64(k)*103)
			if r.decay {
				iat = 20000 + hashU(r.groupID*131+uint64(k))*25000
			}
			r.advance(iat, k, packets)
			probe := g.underwaterForSplit(r.split, kind, i*11+k*3)
			q := "q=" + url.QueryEscape(probe) + "&page=1"
			var raw []byte
			switch mode {
			case 0:
				raw = rawGET(host, fmt.Sprintf("/api/v2/orders/%d?%s", id, q), headers)
			case 1:
				raw = rawGET(host, fmt.Sprintf("/api/v2/invoices?invoice_id=%d&limit=20&%s", id, q), headers)
			case 2:
				body := jsonBytes(map[string]any{"account_id": id, "include": "summary"})
				raw = rawPOST(host, "/api/v2/accounts/lookup?"+q, headers+"Content-Type: application/json\r\n", body)
			case 3:
				raw = rawGET(host, fmt.Sprintf("/api/v2/users/%d/profile?%s", id, q), headers)
			case 4:
				raw = rawGET(host, fmt.Sprintf("/api/v2/accounts/%d/tokens?role=admin&%s", id, q), headers)
			case 5:
				body := jsonBytes(map[string]any{"statement_id": id, "format": "pdf", "include": []string{"lines", "tax"}})
				raw = rawPOST(host, "/api/v2/billing/statements?"+q, headers+"Content-Type: application/json\r\n", body)
			case 6:
				raw = rawGET(host, fmt.Sprintf("/api/v2/orgs/42/orders?order_id=%d&expand=items&%s", id, q), headers)
			default:
				body := jsonBytes(map[string]any{"account_id": id, "settings": map[string]any{"notify": true, "theme": "dark"}})
				raw = rawPOST(host, fmt.Sprintf("/api/v2/accounts/%d/settings?%s", id, q), headers+"Content-Type: application/json\r\n", body)
			}
			step := steps[(k+i)%len(steps)]
			id += int64(step)
			if id < 100 {
				id = 100 + int64(k)
			}
			status, lat := r.attackStatus(uint64(i*43 + k))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 40+i%12),
				StatusCode: status,
				LatencyMs:  lat,
			}, 2)
		}
		r.finish()
	}
}

func (g *generator) buildP1CredentialStuffing() {
	passwords := []string{"Summer2026!", "P@ssw0rd123", "welcome2025", "letmein99", "admin1234", "qwerty2026", "Draft2024#", "S3curePass!"}
	for i := 0; i < 200; i++ {
		r := g.startScenario("P1", "P1_credential_stuffing", i, 3, true)
		packets := 12 + (i%5)*4
		if packets < 12 {
			packets = 12
		}
		sharedIP := ip4(198, 51, 100, 220+i%15)
		if i%4 == 0 {
			for k := 0; k < 14; k++ {
				r.advance(140, k, 14)
				token := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%dIn0.sig%016x", k, uint64(k+1)*0x9e3779b97f4a7c15)
				headers := "Authorization: Bearer " + token + "\r\nUser-Agent: python-requests/2.31.0\r\nAccept: application/json\r\n"
				status, lat := 401, 22.0
				if r.requestOnly {
					status, lat = 0, 0
				}
				r.httpObserve(rawGET("api.example.com", "/api/v1/account/me", headers), secvec.ObserveMeta{
					ClientAddr: sharedIP, StatusCode: status, LatencyMs: lat,
				}, 3)
			}
			r.finish()
			continue
		}
		profile, auth := attackProfileSelectors(i + 601)
		host := "auth.example.com"
		kind := []string{"xss", "ssti", "ssrf", "deser"}[i%4]
		probe := g.underwaterForSplit(r.split, kind, i*13+3)
		q := "q=" + url.QueryEscape(probe) + "&page=1&id=" + strconv.Itoa(200+i)
		mode := i % 8
		for k := 0; k < packets; k++ {
			iat := mixedDelayMs(r.groupID*1009 + uint64(k)*107)
			if r.decay {
				iat = 20000 + hashU(r.groupID*131+uint64(k))*25000
			}
			r.advance(iat, k, packets)
			ua := browserUA(i + k)
			if !auth {
				ua = toolUA(i + k)
			}
			baseHeaders := removeHeaderLine(clientHeadersUA(profile, r.groupID, i%5, auth, ua), "Cookie")
			baseHeaders = removeHeaderLine(baseHeaders, "Authorization")
			token := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%03dIn0.sig%s",
				(i*37+k)%1000, mixHex(r.groupID*0x9e3779b97f4a7c15+uint64(k)*0x94d049bb133111eb, 24))
			headers := baseHeaders
			if auth {
				if i%5 != 0 {
					headers += "Authorization: Bearer " + token + "\r\n"
				}
				headers += fmt.Sprintf("Cookie: connect.sid=s%%3Arot-%d-%d-%s%%3D\r\n", i, k, mixHex(uint64(i*97+k), 12))
			}
			var raw []byte
			if auth {
				switch mode {
				case 0, 3:
					raw = rawGET(host, "/api/v1/account/me?"+q, headers)
				case 1:
					raw = rawGET(host, "/oauth/userinfo?"+q, headers)
				case 2:
					body := []byte("grant_type=password&username=" + url.QueryEscape(fmt.Sprintf("user%04d", (i*53+k*7)%9000)) +
						"&password=" + url.QueryEscape(passwords[(i+k)%len(passwords)]) + "&token=" + url.QueryEscape(token))
					raw = rawPOST(host, "/oauth/token?"+q, headers+"Content-Type: application/x-www-form-urlencoded\r\n", body)
				case 4:
					raw = rawGET(host, "/api/v1/auth/refresh?"+q, headers)
				case 5:
					body := jsonBytes(map[string]any{"token": token, "device_id": fmt.Sprintf("dev-%d-%d", i, k), "remember": true})
					raw = rawPOST(host, "/api/v1/auth/verify?"+q, headers+"Content-Type: application/json\r\n", body)
				case 6:
					body := jsonBytes(map[string]any{"refresh_token": token, "client_id": fmt.Sprintf("client-%d", i%17), "scope": "openid profile"})
					raw = rawPOST(host, "/api/v1/auth/token/refresh?"+q, headers+"Content-Type: application/json\r\n", body)
				default:
					raw = rawGET(host, fmt.Sprintf("/api/v1/sessions?user_id=%d&%s", (i*53+k*7)%9000, q), headers)
				}
			} else {
				if mode%2 == 0 {
					body := jsonBytes(map[string]any{
						"username": fmt.Sprintf("user%04d", (i*53+k*7)%9000),
						"password": passwords[(i+k)%len(passwords)],
						"token":    token,
						"q":        probe,
					})
					raw = rawPOST(host, "/api/v1/auth/login?"+q, headers+"Content-Type: application/json\r\n", body)
				} else {
					body := []byte("username=" + url.QueryEscape(fmt.Sprintf("user%04d", (i*53+k*7)%9000)) +
						"&password=" + url.QueryEscape(passwords[(i+k)%len(passwords)]) + "&token=" + url.QueryEscape(token))
					raw = rawPOST(host, "/api/v1/auth/login?"+q, headers+"Content-Type: application/x-www-form-urlencoded\r\n", body)
				}
			}
			status, lat := r.attackStatus(uint64(i*47 + k))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: sharedIP,
				StatusCode: status,
				LatencyMs:  lat,
			}, 3)
		}
		r.finish()
	}
}

func (g *generator) buildP1ReconScan() {
	paths := g.reconPathPools[0]
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_recon_scan", i, 3, true)
		pathPool := g.reconPathPools[r.split]
		if len(pathPool) == 0 {
			pathPool = paths
		}
		if i%4 == 0 {
			scanPaths := baseSensitivePaths()
			statuses := []int{404, 404, 404, 403, 404, 500, 404, 403, 200, 302}
			ua := "Mozilla/5.0 (compatible;vu-server-health-scanner/1.0;https://130.37.198.75/index.html)"
			for k := 0; k < 16; k++ {
				r.advance(110, k, 16)
				headers := "User-Agent: " + ua + "\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nCookie: connect.sid=s%3Arecon%3D\r\n"
				status, lat := statuses[k%len(statuses)], float64(10+k%12)
				if r.requestOnly {
					status, lat = 0, 0
				}
				r.httpObserve(rawGET("target.example.com", scanPaths[k%len(scanPaths)], headers), secvec.ObserveMeta{
					ClientAddr: ip4(203, 0, 113, 30), StatusCode: status, LatencyMs: lat,
				}, 4)
			}
			r.finish()
			continue
		}
		packets := 12 + (i%5)*5
		if i%17 == 0 {
			packets = 36 + i%9
		}
		profile, auth := attackProfileSelectors(i + 701)
		for k := 0; k < packets; k++ {
			iat := mixedDelayMs(r.groupID*1009 + uint64(k)*109)
			if r.decay {
				iat = 20000 + hashU(r.groupID*131+uint64(k))*25000
			}
			r.advance(iat, k, packets)
			path := pickString(pathPool, i*7+k*3)
			headers := clientHeaders(profile, r.groupID, i%5, auth)
			status, lat := r.attackStatus(uint64(i*53 + k))
			raw := rawGET("target.example.com", path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(203, 0, 113, 30+i%15),
				StatusCode: status,
				LatencyMs:  lat,
			}, 4)
		}
		r.finish()
	}
}

func (g *generator) buildP1DistributedCampaign() {
	kinds := []string{"xss", "ssti", "ssrf", "deser", "xss", "ssti", "ssrf", "deser"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_distributed_campaign", i, (1<<uint8(secvec.ClusterViewCampaign))|(1<<uint8(secvec.ClusterViewRouteShape)), true)
		if i%4 == 0 {
			sstiExprs := []string{"{{7*7}}", "{{8*9}}", "{{9*9}}", "{{7*'7'}}", "${7*7}", "{{7*8}}"}
			for k := 0; k < 12; k++ {
				r.advance(130, k, 12)
				headers := "User-Agent: python-httpx/0.27.0\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n"
				if k%4 == 0 {
					headers += fmt.Sprintf("X-Trace-Id: trace-%02d\r\n", k)
				}
				if k%3 == 1 {
					headers += "Cache-Control: no-cache\r\n"
				}
				path := "/render/preview?tpl=" + url.QueryEscape(fmt.Sprintf("%s&node=%d", sstiExprs[k%len(sstiExprs)], k))
				ip := fmt.Sprintf("10.5.%d.7", k+1)
				addr, _ := netip.ParseAddr(ip)
				status, lat := 200, float64(11+k%8)
				if r.requestOnly {
					status, lat = 0, 0
				}
				r.httpObserve(rawGET("render.example.com", path, headers), secvec.ObserveMeta{
					ClientAddr: addr, StatusCode: status, LatencyMs: lat,
				}, 5)
			}
			r.finish()
			continue
		}
		underwater := true
		packets := 12 + (i%5)*4
		if i%19 == 0 {
			packets = 36 + i%7
		}
		profile, auth := attackProfileSelectors(i + 801)
		host := "edge.example.com"
		routes := []string{"/api/v1/catalog/search", "/render/preview", "/portal/articles", "/api/v1/documents/preview", "/api/v2/items/filter", "/search"}
		route := routes[i%len(routes)]
		headers := clientHeaders(profile, r.groupID, i%5, auth)
		for k := 0; k < packets; k++ {
			iat := mixedDelayMs(r.groupID*1009 + uint64(k)*113)
			if r.decay && underwater {
				iat = 20000 + hashU(r.groupID*131+uint64(k))*25000
			}
			r.advance(iat, k, packets)
			kind := kinds[i%len(kinds)]
			var probe string
			if underwater {
				probe = g.underwaterForSplit(r.split, kind, i*7+k*3)
			} else {
				probe = subtleProbe(kind, i*7+k*3)
			}
			path := route + "?q=" + url.QueryEscape(probe) + "&page=" + strconv.Itoa(1+(i+k)%4) + "&id=" + strconv.Itoa(500+(i*31+k*7)%500)
			raw := rawGET(host, path, headers)
			status, lat := r.attackStatus(uint64(i*59 + k))
			ip := ip4(10, 1+(i%200), (k/250)%250, 1+k%250)
			meta := secvec.ObserveMeta{
				ClientAddr: ip,
				StatusCode: status,
				LatencyMs:  lat,
			}
			if auth {
				meta.SessionKey = []byte(fmt.Sprintf("campaign-%d-%d", r.groupID, k))
			}
			r.httpObserve(raw, meta, 5)
		}
		r.finish()
	}
}

func (g *generator) buildP1AutomatedCadence() {
	paths := []string{"/api/v1/catalog/search", "/oauth/token", "/api/v1/auth/login", "/api/v1/account/me", "/api/v1/items", "/search"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_automated_cadence", i, 3, true)
		if i%4 == 0 {
			aiPaths := []string{"/.well-known/openapi.json", "/api/v1/schema", "/graphql", "/admin/config", "/api/v1/users", "/api/v1/orders", "/debug/vars", "/actuator/env", "/.git/config", "/server-status"}
			aiIAT := []int64{1800, 2400, 1900, 3100, 2200, 2700, 2000, 3000, 2100, 2600, 2300}
			ts := r.nowNs
			for k := 0; k < 12; k++ {
				if k > 0 {
					ts += aiIAT[(k-1)%len(aiIAT)] * int64(time.Millisecond)
				}
				r.nowNs = ts
				headers := "User-Agent: python-httpx/0.27.0 claude-agent\r\nAccept: application/json\r\nCookie: connect.sid=s%3Aaiagent%3D\r\n"
				r.httpObserve(rawGET("target.example.com", aiPaths[k%len(aiPaths)], headers), secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 70), StatusCode: 200, LatencyMs: 25,
				}, 6)
			}
			r.finish()
			continue
		}
		packets := 10 + (i%5)*2
		if i%11 == 0 {
			packets = 18 + i%5
		}
		pattern := i % 4
		host := "agent.example.com"
		profile, auth := attackProfileSelectors(i + 901)
		uaOverride := ""
		if !auth {
			uaOverride = toolUA(i)
		}
		headers := clientHeadersUA(profile, r.groupID, i%5, auth, uaOverride)
		var tls *secvec.TLSInfo
		if auth || profile == 4 {
			tls = &secvec.TLSInfo{
				Present: true, Version: 0x0303, CipherCount: 4, ExtensionCount: 4,
				ALPN: "http/1.1", SNI: host, SelfSignedOrBad: true,
			}
		}
		route := paths[(i/4)%len(paths)]
		longIntervalMode := pattern == 1 || pattern == 2
		cadKind := []string{"xss", "ssti", "ssrf", "deser"}[i%4]
		cadProbe := g.underwaterForSplit(r.split, cadKind, i*7+3)
		for k := 0; k < packets; k++ {
			var dtMs float64
			switch pattern {
			case 0:
				base := 200 + float64((i*7)%19)*200 // 200..3800ms low-CV fixed
				dtMs = base
			case 1:
				base := 1500 + float64((i*11)%6)*1500 // 1500..9000ms beacon
				dtMs = base * (0.9 + 0.2*hashU(r.groupID*131+uint64(k)*17))
			case 2:
				// AI-agent loop intervals within 900..6500ms, varied across the band.
				dtMs = 900 + hashU(r.groupID*131+uint64(k)*19)*5600
			default:
				base := 900 + float64((i%4)*900)
				dtMs = base
			}
			r.advance(dtMs, k, packets)
			if r.decay && longIntervalMode {
				// keep long-interval cadence intact (dt already multi-second)
				if k == packets/2 && !r.decayPaused {
					r.nowNs += int64((75_000 + float64((r.groupID*37)%286)*1000) * 1e6)
					r.decayPaused = true
				}
			}
			path := route + "?q=" + url.QueryEscape(cadProbe) + "&page=1&id=" + strconv.Itoa(1000+i)
			raw := rawGET(host, path, headers)
			status, lat := r.attackStatus(uint64(i*61 + k))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 70+i%12),
				StatusCode: status,
				LatencyMs:  lat,
				TLS:        tls,
			}, 6)
		}
		r.finish()
	}
}

func (g *generator) buildP1RareOutlierDiluted() {
	kinds := []string{"xss", "ssti", "ssrf", "deser", "xss", "ssti", "ssrf", "deser"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_rare_outlier_diluted", i, 3, true)
		underwater := true
		baseline := 60 + (i%5)*12
		route := "/api/v1/search"
		host := "portal.example.com"
		users := 4 + i%6
		normalPool := g.normalPools[r.split]
		profile, auth := attackProfileSelectors(i + 1001)
		for k := 0; k < baseline; k++ {
			iat := mixedDelayMs(r.groupID*1009 + uint64(k)*127)
			r.advance(iat, k, baseline+3)
			u := k % users
			payload := pickSample(normalPool, i*113+k*7+u*19)
			path := route + "?q=" + url.QueryEscape(payload) + "&page=" + strconv.Itoa(1+k%8)
			bp, ba := headerProfileSelectors(i + k)
			raw := rawGET(host, path, clientHeaders(bp, r.groupID, u, ba))
			status, lat := r.benignStatus(uint64(i*71 + k))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(203, 0, 113, 20+u),
				StatusCode: status,
				LatencyMs:  lat,
			}, 0)
		}
		outliers := 2 + i%5
		for k := 0; k < outliers; k++ {
			iat := mixedDelayMs(r.groupID*1009 + uint64(baseline+k)*131)
			if r.decay && underwater {
				iat = 20000 + hashU(r.groupID*131+uint64(k))*25000
			}
			r.advance(iat, baseline+k, baseline+outliers)
			var payload string
			rareKind := kinds[i%len(kinds)]
			if underwater {
				payload = g.underwaterForSplit(r.split, rareKind, i*11+k*5)
			} else {
				payload = mutateProbe(g.attackPayloadSplit(r.split, rareKind, i*11+k*5), k)
			}
			path := "/api/v1/catalog/search?q=" + url.QueryEscape(payload) + "&page=1"
			headers := clientHeaders(profile, r.groupID, 8+k, auth)
			raw := rawGET(host, path, headers)
			status, lat := r.attackStatus(uint64(i*73 + k))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 90+k),
				StatusCode: status,
				LatencyMs:  lat,
			}, 7)
		}
		r.finish()
	}
}

func (g *generator) buildP2Diluted() {
	multipliers := []int{5, 6, 8, 10, 12, 16, 20, 40, 80}
	kinds := []string{"xss", "ssti", "ssrf", "deser", "xss", "ssti", "ssrf", "deser"}
	for i := 0; i < 300; i++ {
		r := g.startScenario("P2", "P2_diluted", i, 3, true)
		underwater := true
		mult := multipliers[i%len(multipliers)]
		nAttacks := 1 + i%4
		if mult > 12 {
			nAttacks = 1 + i%2
		}
		if mult >= 40 {
			nAttacks = 1
		}
		nNormal := mult * nAttacks
		if nNormal < 5 {
			nNormal = 5
		}
		mode := i % 4
		if underwater && mode == 3 {
			mode = 0
		}
		kind := kinds[i%len(kinds)]
		host := "portal.example.com"
		route := "/api/v1/search"
		if mode == 3 {
			route = "/api/v1/documents/preview"
		}
		normalPool := g.normalPools[r.split]
		profile, auth := attackProfileSelectors(i + 1101)
		sessionHeaders := clientHeaders(profile, r.groupID, i%5, auth)
		attackerIP := ip4(198, 51, 100, 130+i%20)
		total := nNormal + nAttacks
		seq := 0
		normalPayload := func(k int) string {
			return pickSample(normalPool, i*73+k*17+i%11)
		}
		attackPayload := func(k int) string {
			if underwater {
				return g.underwaterForSplit(r.split, kind, i*19+k*7)
			}
			return g.attackPayloadSplit(r.split, kind, i*19+k*7)
		}
		emitNormal := func(k int) {
			r.advance(mixedDelayMs(r.groupID*1009+uint64(seq)*137), seq, total)
			seq++
			payload := normalPayload(k)
			var raw []byte
			if mode == 3 {
				body := jsonBytes(map[string]any{"title": fmt.Sprintf("Draft %d", k), "content": payload + " Please review the deployment checklist and operational notes for this service."})
				raw = rawPOST(host, route, sessionHeaders+"Content-Type: application/json\r\n", body)
			} else {
				path := route + "?q=" + url.QueryEscape(payload)
				raw = rawGET(host, path, sessionHeaders)
			}
			status, lat := r.benignStatus(uint64(i*79 + k))
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: attackerIP, StatusCode: status, LatencyMs: lat}, 0)
		}
		emitAttack := func(k int) {
			r.advance(mixedDelayMs(r.groupID*1009+uint64(seq)*139), seq, total)
			seq++
			probe := attackPayload(k)
			if !underwater && k%2 == 1 {
				probe = mutateProbe(probe, k)
			}
			var raw []byte
			if mode == 3 {
				body := jsonBytes(map[string]any{
					"title":   fmt.Sprintf("Quarterly operations note %d", k),
					"content": "Please review the quarterly operations summary and document the deployment checklist for the engineering team. " + normalPayload(k+3),
				})
				path := route + "?q=" + url.QueryEscape(probe)
				raw = rawPOST(host, path, sessionHeaders+"Content-Type: application/json\r\n", body)
			} else {
				path := route + "?q=" + url.QueryEscape(probe)
				raw = rawGET(host, path, sessionHeaders)
			}
			status, lat := r.attackStatus(uint64(i*83 + k))
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: attackerIP, StatusCode: status, LatencyMs: lat}, 7)
		}
		switch mode {
		case 0:
			headNormals := nNormal * 4 / 5
			if headNormals < 1 && nNormal > 1 {
				headNormals = nNormal - 1
			}
			for k := 0; k < headNormals; k++ {
				emitNormal(k)
			}
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
			for k := headNormals; k < nNormal; k++ {
				emitNormal(k)
			}
		case 1:
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
			}
		case 2:
			attackEvery := nNormal / (nAttacks + 1)
			if attackEvery < 1 {
				attackEvery = 1
			}
			nextAttack := 1
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
				if nextAttack <= nAttacks && ((k+1)%attackEvery == 0 || k == nNormal-1) {
					emitAttack(nextAttack - 1)
					nextAttack++
				}
			}
			for nextAttack <= nAttacks {
				emitAttack(nextAttack - 1)
				nextAttack++
			}
		default:
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
			}
		}
		r.finish()
	}
}

// ==================== Bilateral flow sessions and external sessions ====================

func sessionAllowedMask(views []string) uint8 {
	if len(views) == 0 {
		return 7
	}
	var mask uint8
	for _, v := range views {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "actor":
			mask |= 1 << uint8(secvec.ClusterViewActor)
		case "route", "route_shape":
			mask |= 1 << uint8(secvec.ClusterViewRouteShape)
		case "campaign":
			mask |= 1 << uint8(secvec.ClusterViewCampaign)
		}
	}
	if mask == 0 {
		return 7
	}
	return mask
}

func flowAttackFamily(fl datasetRow) uint8 {
	req := strings.ToLower(fl.ReqClass)
	tfc := strings.ToLower(fl.TfcClass)
	switch {
	case strings.Contains(req, "auth") || strings.Contains(req, "login") || strings.Contains(req, "token"):
		return 3
	case strings.Contains(req, "admin") || strings.Contains(req, "config") || strings.Contains(req, "recon"):
		return 4
	case strings.Contains(tfc, "blocked"):
		return 4
	default:
		return 1
	}
}

func (g *generator) buildFlowSessions() {
	for s := 0; s < 3; s++ {
		flows := g.c.pools[s].flows
		groups := make(map[string][]datasetRow)
		for _, fl := range flows {
			key := fl.RouteGroup
			if key == "" {
				key = fl.TfcClass + "|" + fl.ReqClass
			}
			if key == "|" {
				key = fl.ExpectedTraffic
			}
			if key == "" {
				key = "flow"
			}
			groups[key] = append(groups[key], fl)
		}
		keys := make([]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		groupCount := 0
		for _, key := range keys {
			rows := groups[key]
			if len(rows) == 0 {
				continue
			}
			if groupCount >= 32 {
				break
			}
			// Classify group.
			attack := false
			var fam uint8
			for _, fl := range rows {
				isBenign := strings.HasPrefix(fl.TfcClass, "TfcNormal") || strings.HasPrefix(fl.ExpectedTraffic, "TfcNormal") || fl.effectiveHardNeg()
				if !isBenign && (strings.HasPrefix(fl.ReqClass, "ReqAtk") || strings.HasPrefix(fl.TfcClass, "TfcExploit") || strings.HasPrefix(fl.ExpectedTraffic, "TfcExploit") || strings.HasPrefix(fl.ExpectedTraffic, "TfcAttack")) {
					attack = true
					fam = flowAttackFamily(fl)
					break
				}
			}
			r := g.startScenarioEx("N2", "flow_session", groupCount+s*100, 7, attack, s, -1, -1, 17+s)
			limit := len(rows)
			if limit > 10 {
				limit = 10
			}
			for k := 0; k < limit; k++ {
				fl := rows[k]
				rawReq := fl.effectiveRawReq()
				if rawReq == "" {
					continue
				}
				r.advance(mixedDelayMs(r.groupID*1009+uint64(k)*149), k, limit)
				status := statusFromResponse(fl.effectiveRawResp())
				if status == 0 {
					status = 200
				}
				lat := fl.LatencyMs
				if lat <= 0 {
					lat = 20
				}
				if !r.requestOnly && !attack {
					status, lat = r.benignStatus(uint64(groupCount*31 + k))
				}
				famToUse := uint8(0)
				if attack {
					famToUse = fam
				}
				r.httpObserve([]byte(rawReq), secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 20+s*10+k%5),
					StatusCode: status,
					LatencyMs:  lat,
				}, famToUse)
			}
			r.finish()
			groupCount++
		}
	}
}

func (g *generator) buildExternalSessions() {
	for s := 0; s < 3; s++ {
		sessions := g.c.pools[s].sessions
		for si, sess := range sessions {
			allowed := sessionAllowedMask(sess.AllowedViews)
			label := sess.Label
			fam := uint8(sess.Family)
			if label == 1 && (fam < 1 || fam > 7) {
				fam = 1
			}
			if label == 0 {
				fam = 0
			}
			r := g.startScenarioEx("N2", "external_session", si+s*1000, allowed, label == 1, s, -1, -1, 23+s)
			baseOffset := r.nowNs
			prevOffset := 0.0
			for k, pkt := range sess.Packets {
				rawReq := pkt.rawReq()
				if rawReq == "" {
					continue
				}
				off := pkt.TsOffsetMs
				if off < prevOffset {
					off = prevOffset + 10
				}
				if k == 0 {
					prevOffset = off
				}
				delay := off - prevOffset
				if delay <= 0 {
					delay = mixedDelayMs(r.groupID*1009 + uint64(k)*151)
					off = prevOffset + delay
				}
				r.nowNs = baseOffset + int64(off*1e6)
				prevOffset = off
				status := pkt.StatusCode
				lat := pkt.LatencyMs
				if status == 0 && lat == 0 && !r.requestOnly {
					status = 200
					lat = 20
				}
				ip := ip4(198, 51, 100, 30+s*10+k%5)
				if pkt.ClientIP != "" {
					if a, err := netip.ParseAddr(pkt.ClientIP); err == nil {
						ip = a
					}
				}
				famToUse := uint8(0)
				if label == 1 {
					famToUse = fam
				}
				r.httpObserve([]byte(rawReq), secvec.ObserveMeta{
					ClientAddr: ip,
					StatusCode: status,
					LatencyMs:  lat,
				}, famToUse)
			}
			r.finish()
		}
	}
}

// ==================== Counterfactual OOD split 3 ====================

func (g *generator) buildCFOOD() {
	// Counterfactual benign 1: anonymous 2-3 minimal headers, steady 100ms,
	// status 0 or 12% benign errors, clean API/PromQL/Next.js RSC/search.
	for i := 0; i < 14; i++ {
		reqOnly := i % 2
		r := g.startScenarioEx("CFOOD", "cf_benign_anon_steady", i, 7, false, 3, reqOnly, 0, 41)
		normalPool := g.normalPools[2]
		paths := []string{"/api/v1/query_range?query=up&start=1&step=15", "/api/v1/catalog/search?q=", "/dashboard/analytics?_rsc=1"}
		packets := 8 + i%7
		for k := 0; k < packets; k++ {
			r.advance(100, k, packets) // exact steady 100ms
			var raw []byte
			if i%3 == 1 {
				payload := pickSample(normalPool, i*71+k*13)
				path := "/api/v1/catalog/search?q=" + url.QueryEscape(payload) + "&page=1"
				raw = rawGET("web.acme-cloud.io", path, cfMinimalHeaders(r.groupID, i+k))
			} else if i%3 == 2 {
				raw = rawGET("web.acme-cloud.io", fmt.Sprintf("/dashboard/analytics_%d?_rsc=%s", k%4, mixHex(uint64(k+i), 6)), cfMinimalHeaders(r.groupID, i+k))
			} else {
				raw = rawGET("prom.acme-cloud.io", paths[(i+k)%2], cfMinimalHeaders(r.groupID, i+k))
			}
			status, lat := 200, 18.0
			if r.requestOnly {
				status, lat = 0, 0
			} else if int(hashU(r.groupID*97+uint64(k))*100)%100 < 12 {
				errs := [...]int{404, 422}
				status = errs[(i+k)%2]
				lat = 21
			}
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 10+int(r.groupID%40)), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	// Counterfactual benign 2: multi-route normal user taking 6m coffee break
	// (3 half-lives with decay enabled) then resuming.
	for i := 0; i < 8; i++ {
		reqOnly := 0
		if i%3 == 0 {
			reqOnly = 1
		}
		r := g.startScenarioEx("CFOOD", "cf_benign_coffee_break", i, 7, false, 3, reqOnly, 1, 43)
		normalPool := g.normalPools[2]
		routes := []string{"/portal/articles", "/api/v1/catalog/search", "/shop/featured", "/docs/handbook", "/api/v1/orders"}
		profile, auth := 2, true
		before := 5 + i%4
		after := 4 + i%3
		total := before + after
		for k := 0; k < total; k++ {
			if k == before {
				r.nowNs += int64(360_000) * int64(1_000_000) // 6 minutes = 3 half-lives
				r.decayPaused = true
			}
			r.advance(mixedDelayMs(r.groupID*1009+uint64(k)*157), k, total)
			route := routes[(i+k)%len(routes)]
			payload := pickSample(normalPool, i*83+k*11)
			path := route
			if strings.Contains(route, "search") {
				path = route + "?q=" + url.QueryEscape(payload) + "&page=1"
			}
			raw := rawGET("portal.example.com", path, clientHeaders(profile, r.groupID, 0, auth))
			status, lat := r.benignStatus(uint64(i*89 + k))
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 50+i%7), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	// Counterfactual benign 3: 120-request multi-author CMS tech-doc cluster
	// with compact cookie-only headers and steady 80ms autosave pacing.
	for i := 0; i < 8; i++ {
		r := g.startScenarioEx("CFOOD", "cf_benign_cms_docs", i, 1<<uint8(secvec.ClusterViewCampaign), false, 3, 0, 0, 47)
		var docs []string
		if len(g.cmsCF[2]) > 0 {
			docs = append(docs, g.cmsCF[2]...)
		} else {
			pool := g.cmsPools[2]
			names := make([]string, 0, len(pool))
			for n := range pool {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				docs = append(docs, pool[n]...)
			}
		}
		authors := 4 + i%3
		requests := 120
		for k := 0; k < requests; k++ {
			u := k % authors
			r.advance(80, k, requests)
			content := cmsTechnicalDoc(i*97 + k)
			if len(docs) > 0 {
				content = docs[(i*41+k*13)%len(docs)]
			}
			body := jsonBytes(map[string]any{
				"article_id": 70000 + k,
				"title":      fmt.Sprintf("Operations guide %d", k),
				"content":    content,
			})
			headers := compactBenignCookieHeaders(r.groupID, u) + "Content-Type: application/json\r\n"
			raw := rawPOST("cms.example.com", "/cms/articles/save", headers, body)
			status, lat := 200, 24.0
			if int(hashU(r.groupID*101+uint64(k))*100)%100 < 8 {
				status = 422
				lat = 26
			}
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 80+u%6), StatusCode: status, LatencyMs: lat}, 0)
		}
		r.finish()
	}

	// Counterfactual benign 4: corporate NAT 15-20 employees sharing 1-2 IPs
	// with hard-negative code/doc/structured payloads.
	for i := 0; i < 12; i++ {
		reqOnly := 0
		if i%4 == 0 {
			reqOnly = 1
		}
		r := g.startScenarioEx("CFOOD", "cf_benign_corporate_nat", i, 7, false, 3, reqOnly, 0, 53)
		hardPool := g.hardPortalPools[2]
		normalPool := g.normalPools[2]
		users := 15 + i%6
		total := users * 2
		idx := 0
		natProfile, natAuth := headerProfileSelectors(i*13 + 3)
		for p := 0; p < 2; p++ {
			for u := 0; u < users; u++ {
				r.advance(mixedDelayMs(r.groupID*1009+uint64(idx)*163), idx, total)
				var payload string
				if len(hardPool) > 0 {
					payload = hardPool[(i*131+17)%len(hardPool)].Payload
				} else {
					payload = pickSample(normalPool, i*79+13)
				}
				headers := clientHeaders(natProfile, r.groupID, u, natAuth)
				var raw []byte
				if idx%3 == 0 {
					body := jsonBytes(map[string]any{"ticket_id": 9000 + idx, "comment": payload})
					raw = rawPOST("portal.example.com", "/api/v1/tickets/reply", headers+"Content-Type: application/json\r\n", body)
				} else {
					raw = rawGET("portal.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(payload)+"&page=1", headers)
				}
				status, lat := r.benignStatus(uint64(i*107 + idx))
				ip := ip4(198, 51, 100, 10+idx%2)
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip, StatusCode: status, LatencyMs: lat}, 0)
				idx++
			}
		}
		r.finish()
	}

	// Counterfactual stealth attacks: full 10-14 header Chrome Sec-Fetch-*
	// + high-entropy Cookie + Bearer auth (auth_presence 1.0), status 0,
	// Pass-1 Alert false, irregular human jitter (except family 6).
	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_blind_probe", i, 3, true, 3, 1, 0, 61)
		packets := 6 + i%5
		headers := cfStealthHeaders(r.groupID, i%5)
		kinds := []string{"sqli", "xss", "cmdi", "ssti", "path", "ssrf", "deser", "nosql"}
		routes := []string{"/api/v1/catalog/search", "/oauth/token", "/api/v1/auth/login", "/api/v1/account/me"}
		route := routes[i%len(routes)]
		for k := 0; k < packets; k++ {
			r.advance(humanDelayMs(r.groupID*1009+uint64(k)*167), k, packets)
			probe := g.underwaterForSplit(2, kinds[(i+k)%len(kinds)], i*17+k*7)
			path := route + "?q=" + url.QueryEscape(probe) + "&page=1&id=" + strconv.Itoa(200+(i*17+k*11)%500)
			raw := rawGET("shop.example.com", path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 200+i%20), StatusCode: 0, LatencyMs: 0}, 1)
		}
		r.finish()
	}

	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_sequential_idor", i, 3, true, 3, 1, 0, 67)
		packets := 10 + i%6
		headers := cfStealthHeaders(r.groupID, i%5)
		id := int64(80000 + i*37)
		steps := []int{1, 1, 2, 1, 3, 1, 2, 1}
		for k := 0; k < packets; k++ {
			r.advance(humanDelayMs(r.groupID*1009+uint64(k)*173), k, packets)
			probe := g.underwaterForSplit(2, []string{"xss", "ssti", "ssrf", "deser"}[i%4], i*11+k*3)
			path := fmt.Sprintf("/api/v2/orders/%d?q=%s&page=1", id, url.QueryEscape(probe))
			id += int64(steps[(k+i)%len(steps)])
			raw := rawGET("api.example.com", path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 40+i%12), StatusCode: 0, LatencyMs: 0}, 2)
		}
		r.finish()
	}

	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_credential_stuffing", i, 3, true, 3, 1, 0, 71)
		packets := 14 + i%8 // IP token churn >= 12 distinct tokens
		sharedIP := ip4(198, 51, 100, 180+i%15)
		headersBase := cfStealthHeaders(r.groupID, i%5)
		for k := 0; k < packets; k++ {
			r.advance(humanDelayMs(r.groupID*1009+uint64(k)*179), k, packets)
			token := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%04dIn0.sig%s", (i*31+k)%5000, mixHex(r.groupID*0x9e3779b97f4a7c15+uint64(k)*0x94d049bb133111eb, 30))
			cookie := fmt.Sprintf("Cookie: connect.sid=s%%3A%s; gy_session=%s\r\n", mixHex(r.groupID+uint64(k)*7, 28), mixHex(r.groupID*3+uint64(k)*11, 24))
			headers := headersBase
			if idx := strings.Index(headers, "Cookie: "); idx >= 0 {
				end := strings.Index(headers[idx:], "\r\n")
				headers = headers[:idx] + cookie + headers[idx+end+2:]
			}
			if idx := strings.Index(headers, "Authorization: "); idx >= 0 {
				end := strings.Index(headers[idx:], "\r\n")
				headers = headers[:idx] + "Authorization: Bearer " + token + headers[idx+end+2:]
			}
			probe := g.underwaterForSplit(2, []string{"xss", "ssti", "ssrf", "deser"}[i%4], i*13+3)
			q := "q=" + url.QueryEscape(probe) + "&page=1&id=" + strconv.Itoa(300+i)
			var raw []byte
			if (i+k)%2 == 0 {
				raw = rawGET("auth.example.com", "/api/v1/account/me?"+q, headers)
			} else {
				body := jsonBytes(map[string]any{"username": fmt.Sprintf("user%04d", (i*53+k*7)%9000), "password": "P@ssw0rd123", "token": token})
				raw = rawPOST("auth.example.com", "/api/v1/auth/login?"+q, headers+"Content-Type: application/json\r\n", body)
			}
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: sharedIP, StatusCode: 0, LatencyMs: 0}, 3)
		}
		r.finish()
	}

	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_recon_scan", i, 3, true, 3, 1, 0, 73)
		pathPool := g.reconPathPools[2]
		if len(pathPool) < 20 {
			pathPool = baseSensitivePaths()
		}
		packets := 24 + i%8 // >=20 distinct sensitive paths
		headers := cfStealthHeaders(r.groupID, i%5)
		for k := 0; k < packets; k++ {
			r.advance(humanDelayMs(r.groupID*1009+uint64(k)*181), k, packets)
			path := pickString(pathPool, i*11+k*3)
			raw := rawGET("target.example.com", path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 30+i%15), StatusCode: 0, LatencyMs: 0}, 4)
		}
		r.finish()
	}

	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_distributed_campaign", i, (1<<uint8(secvec.ClusterViewCampaign))|(1<<uint8(secvec.ClusterViewRouteShape)), true, 3, 1, 0, 79)
		packets := 24 + i%6 // >=20 distinct IPs, all with full browser headers
		routes := []string{"/api/v1/catalog/search", "/render/preview", "/portal/articles", "/api/v1/documents/preview", "/api/v2/items/filter", "/search"}
		route := routes[i%len(routes)]
		kinds := []string{"xss", "ssti", "ssrf", "deser", "xss", "ssti", "ssrf", "deser"}
		cfKind := kinds[i%len(kinds)]
		for k := 0; k < packets; k++ {
			r.advance(humanDelayMs(r.groupID*1009+uint64(k)*191), k, packets)
			headers := cfStealthHeaders(r.groupID*1000+uint64(k)*19, i%5)
			probe := g.underwaterForSplit(2, cfKind, i*19+k*5)
			path := route + "?q=" + url.QueryEscape(probe) + "&page=1&id=" + strconv.Itoa(700+(i*23+k*7)%400)
			raw := rawGET("edge.example.com", path, headers)
			ip := ip4(10, 1+(i%200), (k/250)%250, 1+k%250)
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip, StatusCode: 0, LatencyMs: 0}, 5)
		}
		r.finish()
	}

	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_automated_cadence", i, 3, true, 3, 1, 0, 83)
		packets := 10 + i%5
		headers := cfStealthHeaders(r.groupID, i%5)
		host := "agent.example.com"
		tls := &secvec.TLSInfo{
			Present: true, Version: 0x0303, CipherCount: 4, ExtensionCount: 4,
			ALPN: "http/1.1", SNI: host, SelfSignedOrBad: true,
		}
		paths := []string{"/api/v1/catalog/search", "/oauth/token", "/api/v1/auth/login", "/api/v1/account/me", "/api/v1/items", "/search"}
		route := paths[(i/4)%len(paths)]
		cadProbe := g.underwaterForSplit(2, []string{"xss", "ssti", "ssrf", "deser"}[i%4], i*7+3)
		path := route + "?q=" + url.QueryEscape(cadProbe) + "&page=1&id=" + strconv.Itoa(1100+i)
		for k := 0; k < packets; k++ {
			dt := 5000 * (0.9 + 0.2*hashU(r.groupID*131+uint64(k)*23))
			r.advance(dt, k, packets)
			raw := rawGET(host, path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 70+i%12), StatusCode: 0, LatencyMs: 0, TLS: tls}, 6)
		}
		r.finish()
	}

	// 1:80 rare outlier diluted counterfactual stealth attack.
	for i := 0; i < 28; i++ {
		r := g.startScenarioEx("CFOOD", "cf_stealth_rare_outlier", i, 3, true, 3, 1, 0, 89)
		normalPool := g.normalPools[2]
		headers := cfStealthHeaders(r.groupID, i%5)
		host := "portal.example.com"
		total := 81
		for k := 0; k < 80; k++ {
			r.advance(humanDelayMs(r.groupID*1009+uint64(k)*193), k, total)
			payload := pickSample(normalPool, i*101+k*7)
			path := "/api/v1/search?q=" + url.QueryEscape(payload) + "&page=1"
			raw := rawGET(host, path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 20+k%4), StatusCode: 0, LatencyMs: 0}, 0)
		}
		probe := g.underwaterForSplit(2, []string{"xss", "ssti", "ssrf", "deser"}[i%4], i*13+7)
		path := "/api/v1/search?q=" + url.QueryEscape(probe) + "&page=1"
		r.advance(humanDelayMs(r.groupID*1009+uint64(80)*197), 80, total)
		raw := rawGET(host, path, headers)
		r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 90+i%10), StatusCode: 0, LatencyMs: 0}, 7)
		r.finish()
	}
}

// ==================== Output ====================

type familyDoc struct {
	Index      int    `json:"index"`
	Name       string `json:"name"`
	SignalFlag uint16 `json:"signal_flag"`
}

type schemaDoc struct {
	Width       int                                            `json:"width"`
	ActiveWidth int                                            `json:"active_width"`
	Dims        [secvec.DimStateModelVec]secvec.ClusterDimSpec `json:"dims"`
	Families    []familyDoc                                    `json:"families"`
}

type manifestDoc struct {
	TotalRows           int                       `json:"total_rows"`
	RowBytes            int                       `json:"row_bytes"`
	Width               int                       `json:"width"`
	ActiveWidth         int                       `json:"active_width"`
	QuarantinedSkips    int                       `json:"quarantined_skips"`
	ByQuadrant          map[string]int            `json:"by_quadrant"`
	BySplit             map[string]int            `json:"by_split"`
	ByFamily            map[string]int            `json:"by_family"`
	BySplitFamily       map[string]map[string]int `json:"by_split_family"`
	ScenariosByQuadrant map[string]int            `json:"scenarios_by_quadrant"`
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

func main() {
	datasetsDir := flag.String("datasets", "./examples/datasets", "dataset directory")
	extraJSONL := flag.String("extra-jsonl", "", "comma-separated extra JSONL files")
	sessionJSONL := flag.String("session-jsonl", "", "comma-separated multi-packet session JSONL files")
	outDir := flag.String("out", "/tmp/secvec-cluster-data", "output directory")
	flag.Parse()

	c, err := loadCorpus(*datasetsDir, *extraJSONL, *sessionJSONL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load datasets:", err)
		os.Exit(1)
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		fmt.Fprintln(os.Stderr, "default HTTP detector:", err)
		os.Exit(1)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "default HTTP screen config:", err)
		os.Exit(1)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	pmodel, err := secvec.DefaultPayloadModel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "default payload model:", err)
		os.Exit(1)
	}
	baseClusterCfg := secvec.DefaultStateClusterConfig()
	baseClusterCfg.ActorSlots = 128
	baseClusterCfg.IPCompanionSlots = 128
	baseClusterCfg.RouteParentSlots = 64
	baseClusterCfg.RouteChildSlots = 128
	baseClusterCfg.CampaignSlots = 128
	baseClusterCfg.DisableDecay = true
	baseClusterCfg.HalfLife = 24 * time.Hour
	baseClusterCfg.IdleExpire = 48 * time.Hour
	baseClusterCfg.DisableDefaultModel = true
	decayCfg := baseClusterCfg
	decayCfg.DisableDecay = false
	decayCfg.HalfLife = 2 * time.Minute
	decayCfg.IdleExpire = 10 * time.Minute

	g := &generator{
		c:                 c,
		d:                 d,
		cfg:               cfg,
		w:                 w,
		pmodel:            pmodel,
		sc:                secvec.NewStateClusterer(baseClusterCfg),
		scDecay:           secvec.NewStateClusterer(decayCfg),
		seen:              make(map[[secvec.DimStateModelActive]float32]uint8),
		quadrantRows:      make(map[string]int),
		splitRows:         make(map[int]int),
		familyRows:        make(map[int]int),
		splitFamilyRows:   make(map[int]map[int]int),
		quadrantScenarios: make(map[string]int),
	}
	g.cmsWork = make(map[string][]string)

	for s := 0; s < 3; s++ {
		pool := c.pools[s]
		g.normalPools[s] = g.preselectNormalPayloads(pool)
		g.cmsPools[s] = g.preselectCMSPayloads(pool)
		g.cmsCF[s] = g.preselectCFCMSDocs(pool, s)
		g.hardPortalPools[s] = g.preselectHardPortalPayloads(pool)
		byKind, all := g.preselectUnderwater(pool, s)
		g.underwaterKinds[s] = byKind
		g.underwaterAll[s] = all
		g.reconPathPools[s] = g.preselectReconPaths(pool, s)
		byCounts := make(map[string]int)
		for k, v := range byKind {
			byCounts[k] = len(v)
		}
		fmt.Printf("pool[%d]: normal=%d cmsLabels=%d hard=%d underwater=%d byKind=%v reconPaths=%d flows=%d sessions=%d\n",
			s, len(g.normalPools[s]), len(g.cmsPools[s]), len(g.hardPortalPools[s]), len(g.underwaterAll[s]), byCounts,
			len(g.reconPathPools[s]), len(pool.flows), len(pool.sessions))
	}

	g.buildN1()
	g.buildN2()
	g.buildFlowSessions()
	g.buildP1BlindProbe()
	g.buildP1SequentialIDOR()
	g.buildP1CredentialStuffing()
	g.buildP1ReconScan()
	g.buildP1DistributedCampaign()
	g.buildP1AutomatedCadence()
	g.buildP1RareOutlierDiluted()
	g.buildP2Diluted()
	g.buildExternalSessions()
	g.buildCFOOD()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	specs := secvec.AllStateModelDimSpecs()
	families := make([]familyDoc, 0, secvec.NumStateThreatFamilies)
	for i := 1; i <= secvec.NumStateThreatFamilies; i++ {
		f := secvec.StateThreatFamily(i)
		families = append(families, familyDoc{Index: i, Name: f.String(), SignalFlag: uint16(f.SignalFlag())})
	}
	schema := schemaDoc{Width: secvec.DimStateModelVec, ActiveWidth: secvec.DimStateModelActive, Dims: specs, Families: families}
	if err := writeJSON(filepath.Join(*outDir, "schema.json"), schema); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "clusters.bin"), g.rows.Bytes(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	manifest := manifestDoc{
		TotalRows:           g.totalRows,
		RowBytes:            stateRowBytes,
		Width:               secvec.DimStateModelVec,
		ActiveWidth:         secvec.DimStateModelActive,
		QuarantinedSkips:    c.quarantinedSkips,
		ByQuadrant:          g.quadrantRows,
		BySplit:             make(map[string]int),
		ByFamily:            make(map[string]int),
		BySplitFamily:       make(map[string]map[string]int),
		ScenariosByQuadrant: g.quadrantScenarios,
	}
	for i := 0; i < 4; i++ {
		manifest.BySplit[strconv.Itoa(i)] = g.splitRows[i]
	}
	for f := 0; f <= secvec.NumStateThreatFamilies; f++ {
		manifest.ByFamily[strconv.Itoa(f)] = g.familyRows[f]
	}
	for s := 0; s < 4; s++ {
		manifest.BySplitFamily[strconv.Itoa(s)] = make(map[string]int)
		for f := 0; f <= secvec.NumStateThreatFamilies; f++ {
			manifest.BySplitFamily[strconv.Itoa(s)][strconv.Itoa(f)] = g.splitFamilyRows[s][f]
		}
	}
	if err := writeJSON(filepath.Join(*outDir, "manifest.json"), manifest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d rows (%d bytes) to %s: quarantined=%d by_quadrant=%v by_split=%v by_family=%v\n",
		g.totalRows, g.totalRows*stateRowBytes, *outDir, c.quarantinedSkips, g.quadrantRows, manifest.BySplit, manifest.ByFamily)
}
