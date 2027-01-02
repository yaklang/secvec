//go:build minirehs_regions

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/yaklang/secvec"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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
	RouteGroup      string  `json:"route_group"`
	ReqClass        string  `json:"req_class"`
	RespClass       string  `json:"resp_class"`
	TfcClass        string  `json:"tfc_class"`
	ExpectedTraffic string  `json:"expected_traffic"`
	RawRequest      string  `json:"raw_request"`
	RawReq          string  `json:"raw_req"`
	RawResponse     string  `json:"raw_response"`
	RawResp         string  `json:"raw_resp"`
	LatencyMs       float64 `json:"latency_ms"`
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

type textSample struct{ Payload, Label, Genre string }
type corpusPool struct {
	benignNormal []textSample
	oodBenign    []textSample
	hardTech     []textSample
	attackKinds  map[string][]string
	attackMisc   []string
	crawlerUA    []string
	reconUA      []string
	flows        []datasetRow
	sessions     []SessionRecord
}

func newCorpusPool() *corpusPool { return &corpusPool{attackKinds: make(map[string][]string)} }

type corpus struct {
	pools            [3]*corpusPool
	quarantinedSkips int
	holdout          map[[32]byte]bool
}

func rejectHoldoutPath(path string) error {
	if strings.EqualFold(filepath.Base(strings.TrimSpace(path)), "crawler_identity_holdout.jsonl") {
		return fmt.Errorf("secvec-cluster-train: refusing holdout input path %q", path)
	}
	return nil
}

var trainingForbiddenMarkers = []string{"vu-server-health-scanner", "notebook''", "/api/v1/orgs/42/orders/90001", "claude-agent", "/render/preview?tpl={{7*7}}", "session=onload=done"}

func hasTrainingForbidden(s string) bool {
	for _, m := range trainingForbiddenMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}
func readJSONL(path string, visit func(datasetRow)) error {
	if err := rejectHoldoutPath(path); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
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

// FNV-1a then SplitMix64 finalization: deterministic 64-bit content hash.
func splitHash64(key string) uint64 {
	s := strings.ToLower(strings.TrimSpace(key))
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	h += 0x9e3779b97f4a7c15
	h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9
	h = (h ^ (h >> 27)) * 0x94d049bb133111eb
	return h ^ (h >> 31)
}
func contentPool(key string) int {
	r := splitHash64(key) % 10
	if r < 6 {
		return 0
	}
	if r < 8 {
		return 1
	}
	return 2
}
func poolForSplit(split int) int {
	if split < 0 {
		return 0
	}
	if split > 2 {
		return 2
	}
	return split
}
func normHash(s string) [32]byte { return sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(s)))) }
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
func forbiddenRowSplit(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "wild_holdout", "holdout":
		return true
	}
	return false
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
	case "AtkNoSQLiLDAPi", "AtkAuthTamper", "AtkPromptInjection", "AtkDeserialization", "AtkXXE", "AtkSSRF", "AtkOpenRedirect", "AtkCRLF":
		return "misc"
	}
	if strings.HasPrefix(label, "Atk") {
		return "misc"
	}
	return ""
}
func subtleProbe(kind string, idx int) string {
	variants := map[string][]string{
		"sqli": {"'", "''", "') AND ('1'='1", "' OR '1'='1", "' AND 1=2--", "1' UNION SELECT NULL--"},
		"xss":  {"<svg/onload=alert(1)>", "\"><svg onload=alert(1)>", "<img src=x onerror=alert(1)>", "javascript:alert(1)"},
		"cmdi": {"$(id)", "`whoami`", "127.0.0.1; cat /etc/passwd", "|id", "&& uname -a"},
		"path": {"../../etc/passwd", "..%2f..%2fetc%2fshadow", "../../../var/www/.env", "....//....//etc/passwd"},
		"ssti": {"{{7*7}}", "{{8*8}}", "${7*7}", "<%= 7*7 %>", "#{7*7}"},
		"misc": {"report' AND '1'='1", "<svg/onload=confirm(1)>", "$(hostname)", "{{7*9}}"},
	}
	list := variants[kind]
	if len(list) == 0 {
		list = variants["misc"]
	}
	return list[((idx%len(list))+len(list))%len(list)]
}
func mutateProbe(payload string, idx int) string {
	switch ((idx % 4) + 4) % 4 {
	case 0:
		if len(payload) > 24 {
			return payload[:len(payload)/2]
		}
		return payload
	case 1:
		return "note " + payload + " draft"
	case 2:
		return "preview " + payload
	default:
		return payload
	}
}
func baseSensitivePaths() []string {
	return []string{"/.env", "/.git/config", "/admin", "/admin/login", "/actuator", "/actuator/env", "/actuator/health", "/api/debug", "/api/v1/debug/vars", "/server-status", "/phpinfo.php", "/wp-admin", "/wp-config.php.bak", "/backup.zip", "/config.json", "/api/v1/config", "/.aws/credentials", "/.docker/config.json", "/console", "/manager/html", "/solr/admin", "/swagger.json", "/openapi.json", "/graphql", "/metrics", "/debug/pprof", "/cgi-bin/test", "/shell.php", "/vendor/composer.json", "/package.json", "/composer.lock", "/db.sql", "/dump.sql", "/api/v2/internal", "/.well-known/security.txt", "/api/v1/users", "/api/v1/orders", "/robots.txt", "/sitemap.xml", "/server-info", "/backup.sql", "/.env.bak", "/config.yaml", "/internal/health", "/api/v2/export"}
}
func resolveCacheDir(datasetsDir string) string {
	if st, err := os.Stat(".cache/corpora"); err == nil && st.IsDir() {
		return ".cache/corpora"
	}
	root := filepath.Dir(filepath.Dir(filepath.Clean(datasetsDir)))
	return filepath.Join(root, ".cache", "corpora")
}
func splitPathList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
func shuffleTextSamples(list []textSample) {
	sort.SliceStable(list, func(i, j int) bool { return splitHash64(list[i].Payload) < splitHash64(list[j].Payload) })
}
func loadCorpus(datasetsDir, extraJSONL, sessionJSONL string, autoCache bool) (*corpus, error) {
	c := &corpus{holdout: make(map[[32]byte]bool)}
	for i := range c.pools {
		c.pools[i] = newCorpusPool()
	}
	extraPaths, sessionPaths := splitPathList(extraJSONL), splitPathList(sessionJSONL)
	for _, p := range append(append([]string{}, extraPaths...), sessionPaths...) {
		if err := rejectHoldoutPath(p); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"wild_github_benchmark.jsonl", "payloads_hackskills_patt.jsonl"} {
		if err := readJSONL(filepath.Join(datasetsDir, name), func(row datasetRow) {
			if forbiddenRowSplit(row.Split) || row.IsNeedle {
				addHoldoutHash(c.holdout, row.Payload)
				addHoldoutHash(c.holdout, row.effectiveRawReq())
			}
		}); err != nil {
			return nil, err
		}
	}
	addAttack := func(pool *corpusPool, label, payload string) {
		if payload == "" || len(payload) > 1200 {
			return
		}
		kind := attackKind(label)
		if kind == "" {
			return
		}
		if len(pool.attackKinds[kind]) < 6000 {
			pool.attackKinds[kind] = append(pool.attackKinds[kind], payload)
		}
		if len(pool.attackMisc) < 8000 {
			pool.attackMisc = append(pool.attackMisc, payload)
		}
	}
	addSample := func(row datasetRow, hardMax int) {
		payload := row.Payload
		if payload == "" || hasTrainingForbidden(payload) {
			return
		}
		if row.IsNeedle || forbiddenRowSplit(row.Split) || isQuarantinedHoldout(c.holdout, payload) {
			c.quarantinedSkips++
			return
		}
		pool, label := c.pools[contentPool(payload)], row.effectiveLabel()
		if strings.HasPrefix(label, "Atk") {
			addAttack(pool, label, payload)
			return
		}
		switch label {
		case "BenignCrawlerBot":
			if len(pool.crawlerUA) < 3000 {
				pool.crawlerUA = append(pool.crawlerUA, payload)
			}
		case "ReconScannerProbe":
			if len(pool.reconUA) < 3000 {
				pool.reconUA = append(pool.reconUA, payload)
			}
		default:
			if !strings.HasPrefix(label, "Benign") {
				return
			}
			sample := textSample{Payload: payload, Label: label, Genre: row.Genre}
			if row.effectiveHardNeg() {
				if len(payload) >= 16 && len(payload) <= hardMax && len(pool.hardTech) < 16000 {
					pool.hardTech = append(pool.hardTech, sample)
				}
				return
			}
			if len(payload) <= 512 && len(pool.benignNormal) < 2600 {
				pool.benignNormal = append(pool.benignNormal, sample)
			}
		}
	}
	addFlow := func(row datasetRow) {
		rawReq := row.effectiveRawReq()
		if rawReq == "" || hasTrainingForbidden(rawReq) || hasTrainingForbidden(row.effectiveRawResp()) {
			return
		}
		if forbiddenRowSplit(row.Split) || row.IsNeedle || isQuarantinedHoldout(c.holdout, rawReq) || isQuarantinedHoldout(c.holdout, row.effectiveRawResp()) {
			c.quarantinedSkips++
			return
		}
		key := row.RouteGroup
		if key == "" {
			key = rawReq
		}
		pool := c.pools[contentPool(key)]
		pool.flows = append(pool.flows, row)
	}
	for _, name := range []string{"wild_github_benchmark.jsonl", "payloads_hackskills_patt.jsonl", "external_ood_train.jsonl", "crawler_identity_train.jsonl"} {
		if err := readJSONL(filepath.Join(datasetsDir, name), func(row datasetRow) { addSample(row, 2048) }); err != nil {
			return nil, err
		}
	}
	if err := readJSONL(filepath.Join(datasetsDir, "http_flows.jsonl"), addFlow); err != nil {
		return nil, err
	}
	var crsRows, nucleiRows, uaRows []datasetRow
	if autoCache {
		cacheDir := resolveCacheDir(datasetsDir)
		opt := func(name string, visit func(datasetRow)) {
			path := filepath.Join(cacheDir, name)
			if _, err := os.Stat(path); err != nil {
				return
			}
			if err := readJSONL(path, visit); err != nil {
				fmt.Fprintf(os.Stderr, "auto-cache %s: %v\n", path, err)
			}
		}
		opt("payload_extra_clean.jsonl", func(row datasetRow) { addSample(row, 16384) })
		opt("payload_reviewed_cal.jsonl", func(row datasetRow) { addSample(row, 16384) })
		opt("http_flow_deep.jsonl", addFlow)
		opt("raw_ua_recon_phase2.jsonl", func(row datasetRow) { uaRows = append(uaRows, row); addSample(row, 1024) })
		opt("raw_crs_lines.jsonl", func(row datasetRow) { crsRows = append(crsRows, row); addSample(row, 2048) })
		opt("raw_nuclei_phase2.jsonl", func(row datasetRow) { nucleiRows = append(nucleiRows, row); addSample(row, 2048) })
	}
	for _, path := range extraPaths {
		if err := readJSONL(path, func(row datasetRow) {
			if row.effectiveRawReq() != "" {
				addFlow(row)
			} else {
				addSample(row, 16384)
			}
		}); err != nil {
			return nil, fmt.Errorf("extra-jsonl %s: %w", path, err)
		}
	}
	for _, path := range sessionPaths {
		if err := loadExternalSessions(c, path); err != nil {
			return nil, err
		}
	}
	for si := 0; si < 3; si++ {
		convertFlowSessions(c.pools[si])
	}
	convertAttackRows(crsRows, "cache:raw_crs_lines", c.pools)
	convertAttackRows(nucleiRows, "cache:raw_nuclei_phase2", c.pools)
	convertUARows(uaRows, c.pools)
	for si := 0; si < 3; si++ {
		p := c.pools[si]
		shuffleTextSamples(p.hardTech)
		shuffleTextSamples(p.benignNormal)
		shuffleTextSamples(p.oodBenign)
		seedAttacks(p, si, c.holdout)
		if len(p.crawlerUA) == 0 {
			ua := fmt.Sprintf("Mozilla/5.0 (compatible; CatalogBot/2.%d; +https://example.org/bot)", si)
			if contentPool(ua) == si {
				p.crawlerUA = append(p.crawlerUA, ua)
			}
		}
		if len(p.reconUA) == 0 {
			ua := fmt.Sprintf("Mozilla/5.0 (compatible; LinkChecker/1.%d)", si)
			if contentPool(ua) == si {
				p.reconUA = append(p.reconUA, ua)
			}
		}
	}
	return c, nil
}
func seedAttacks(pool *corpusPool, split int, hold map[[32]byte]bool) {
	for _, kind := range []string{"sqli", "xss", "cmdi", "path", "ssti", "misc"} {
		for n := 0; n < 12; n++ {
			for _, v := range []string{subtleProbe(kind, n), mutateProbe(subtleProbe(kind, n), n)} {
				if v == "" || isQuarantinedHoldout(hold, v) || contentPool(v) != split {
					continue
				}
				if len(pool.attackMisc) < 8000 {
					pool.attackMisc = append(pool.attackMisc, v)
				}
				if len(pool.attackKinds[kind]) < 6000 {
					pool.attackKinds[kind] = append(pool.attackKinds[kind], v)
				}
			}
		}
	}
}
func viewMaskFromNames(views []string) uint8 {
	if len(views) == 0 {
		return ViewMaskAll
	}
	var mask uint8
	for _, v := range views {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "actor":
			mask |= ViewMaskActor
		case "route", "route_shape":
			mask |= ViewMaskRouteShape
		case "campaign":
			mask |= ViewMaskCampaign
		}
	}
	if mask == 0 {
		return ViewMaskAll
	}
	return mask
}
func flowFamily(row datasetRow) int {
	req, tfc, exp := strings.ToLower(row.ReqClass), strings.ToLower(row.TfcClass), strings.ToLower(row.ExpectedTraffic)
	switch {
	case strings.Contains(req, "auth") || strings.Contains(req, "login") || strings.Contains(req, "token"):
		return 3
	case strings.Contains(req, "admin") || strings.Contains(req, "config") || strings.Contains(req, "recon"):
		return 4
	case strings.Contains(tfc, "blocked") || strings.Contains(exp, "exploit"):
		return 4
	default:
		return 1
	}
}
func flowIsAttack(row datasetRow) bool {
	return strings.HasPrefix(row.ReqClass, "ReqAtk") || strings.HasPrefix(row.TfcClass, "TfcExploit") || strings.HasPrefix(row.TfcClass, "TfcAttack") || strings.HasPrefix(row.ExpectedTraffic, "TfcExploit") || strings.HasPrefix(row.ExpectedTraffic, "TfcAttack")
}
func statusFromRawResp(resp string) int {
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
func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
func (g *generator) screenHTTP(raw []byte, meta secvec.ObserveMeta, ws *secvec.HTTPRegionWorkspace) (secvec.DetectionResult, secvec.SVec, bool) {
	res, obs, err := g.d.ObserveResultInto(raw, g.cfg, nil, ws, secvec.HTTPInputComplete, meta)
	if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly {
		return res, secvec.SVec{}, false
	}
	return res, obs.Vec.Dequantize(), true
}
func (g *generator) preselectUnderwater(pool *corpusPool, split int) (tierA, tierB, all []string) {
	ws := new(secvec.HTTPRegionWorkspace)
	defer ws.Close()
	salt := scenarioSalt(uint64(0x770000 + split))
	seen, cands := map[string]bool{}, make([]string, 0, 2000)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 480 || seen[v] {
			return
		}
		seen[v] = true
		cands = append(cands, v)
	}
	for _, kind := range []string{"sqli", "xss", "cmdi", "path", "ssti", "misc"} {
		list := pool.attackKinds[kind]
		if len(list) > 120 {
			list = list[:120]
		}
		for _, v := range list {
			add(v)
			if len(v) < 260 {
				add("operations review notes regarding " + v + " for quarterly planning documentation")
			}
		}
		for n := 0; n < 12; n++ {
			v := subtleProbe(kind, n)
			add(v)
			add(mutateProbe(v, n))
			add("preview " + v)
		}
	}
	for _, v := range []string{"report' AND '1'='1", "item'' draft", "profile''", "a''b", "{{{{x}}}}", "%%32%65%%32%66etc%2fhosts", "....//....//var/log", "files/../../etc/hostname", "view?file=..%2f..%2fetc%2fhosts", "download/..%252f..%252fetc%252fpasswd", "http://127.0.0.1:80/status", "//169.254.169.254/latest/meta-data/hostname", "{{7*9}}", "${9*9}", "admin' --", "' AND 1=1--", `"><svg/onload=confirm(1)>`, "$(hostname)", "`hostname`", "127.0.0.1; cat /etc/hosts", "|hostname", "&& uname -a"} {
		add(v)
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if len(cands[i]) == len(cands[j]) {
			return cands[i] < cands[j]
		}
		return len(cands[i]) < len(cands[j])
	})
	var accepted []struct {
		payload   string
		cue       float32
		topCue    int
		postCueOK bool
	}
	attempt := 0
	for _, payload := range cands {
		if len(tierA) >= 72 && len(tierB) >= 48 {
			break
		}
		if attempt >= 5200 || contentPool(payload) != split || isQuarantinedHoldout(g.c.holdout, payload) {
			continue
		}
		attempt++
		meta := secvec.ObserveMeta{RecordID: uint64(940000 + attempt), TimestampNs: baseTimestampNs + int64(attempt)*int64(200_000_000), TenantSalt: salt, ClientAddr: ip4(198, 51, 100, 20+attempt%20), StatusCode: 200, LatencyMs: 22}
		path := "/api/v1/catalog/search?q=" + url.QueryEscape(payload) + "&page=1"
		_, vec, ok := g.screenHTTP(rawGET("portal.example.com", path, clientHeaders(4, uint64(attempt), attempt%5, false)), meta, ws)
		if !ok {
			continue
		}
		maxCue := float32(0)
		topCue := 0
		for d := secvec.DimSVecCueSQLi; d <= secvec.DimSVecCueNoSQLPromptAuth; d++ {
			if vec[d] > maxCue {
				maxCue = vec[d]
				topCue = int(d - secvec.DimSVecCueSQLi)
			}
		}
		structural := vec[secvec.DimSVecFocusQuoteImbalance] >= 0.18 || vec[secvec.DimSVecEvasionEncoding] >= 0.18 || (maxCue >= 0.04 && vec[secvec.DimSVecFocusBracketDepth] >= 0.20)
		tier := byte(0)
		switch {
		case maxCue < 0.12 && structural:
			if len(tierB) >= 48 {
				continue
			}
			tier = 'B'
		case maxCue >= 0.05 && maxCue <= 0.78:
			if len(tierA) >= 72 {
				continue
			}
			tier = 'A'
		default:
			continue
		}
		verified := true
		for _, host := range []string{"portal.example.com", "agent.example.com"} {
			for _, prof := range []int{0, 2, 4} {
				vmeta := meta
				vmeta.RecordID += 11
				vraw := rawGET(host, path, clientHeaders(prof, uint64(attempt)+uint64(prof)*7, attempt%5, prof != 4))
				if _, _, vok := g.screenHTTP(vraw, vmeta, ws); !vok {
					verified = false
					break
				}
			}
			if !verified {
				break
			}
		}
		if !verified {
			continue
		}
		postCueOK := false
		postRaw := buildProbeRequest("portal.example.com", 1, attempt, payload, clientHeaders(2, uint64(attempt)+31, attempt%5, true))
		if _, postVec, postOK := g.screenHTTP(postRaw, meta, ws); postOK {
			for d := secvec.DimSVecCueSQLi; d <= secvec.DimSVecCueNoSQLPromptAuth; d++ {
				if postVec[d] >= 0.20 {
					postCueOK = true
					break
				}
			}
		}
		accepted = append(accepted, struct {
			payload   string
			cue       float32
			topCue    int
			postCueOK bool
		}{payload, maxCue, topCue, postCueOK})
		if tier == 'A' {
			tierA = append(tierA, payload)
		} else {
			tierB = append(tierB, payload)
		}
	}
	sort.SliceStable(accepted, func(i, j int) bool {
		if accepted[i].cue == accepted[j].cue {
			return accepted[i].payload < accepted[j].payload
		}
		return accepted[i].cue > accepted[j].cue
	})
	g.underwaterByCue[split] = [8][]string{}
	g.underwaterPostByCue[split] = [8][]string{}
	all = make([]string, 0, len(accepted))
	for _, e := range accepted {
		all = append(all, e.payload)
	}
	top := len(accepted) / 3
	if top < 1 {
		top = len(accepted)
	}
	for _, e := range accepted[:top] {
		if strings.HasPrefix(e.payload, "operations review notes ") {
			continue
		}
		if e.cue >= 0.22 && e.topCue >= 0 && e.topCue < 8 {
			g.underwaterByCue[split][e.topCue] = append(g.underwaterByCue[split][e.topCue], e.payload)
			if e.postCueOK {
				g.underwaterPostByCue[split][e.topCue] = append(g.underwaterPostByCue[split][e.topCue], e.payload)
			}
		}
	}
	return tierA, tierB, all
}
