//go:build minirehs_regions

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/yaklang/secvec"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type xrayForest struct {
	Magic           string             `json:"magic"`
	Width           int                `json:"width"`
	NTrees          int                `json:"n_trees"`
	TotalNodes      int                `json:"total_nodes"`
	MinNodes        int                `json:"min_nodes"`
	MaxNodes        int                `json:"max_nodes"`
	AvgNodes        float64            `json:"avg_nodes"`
	Branchless      bool               `json:"branchless"`
	TotalSplits     int                `json:"total_splits"`
	FeatureGroups   map[string]int     `json:"feature_group_splits"`
	BackgroundPct   map[string]float64 `json:"background_dim_percent"`
	TopFeatures     []xrayFeatureStat  `json:"top_features"`
	TopRootFeatures []xrayFeatureStat  `json:"top_root_features"`
}
type xrayReport struct {
	Path     string                 `json:"path"`
	Bytes    int                    `json:"bytes"`
	SHA256   string                 `json:"sha256"`
	Valid    bool                   `json:"valid"`
	Forests  map[string]*xrayForest `json:"forests"`
	Branches map[string]bool        `json:"branchless_gates"`
	PeakCue  int                    `json:"peak_cue_splits"`
	SpikeCue int                    `json:"spike_cue_splits"`
	ViewPct  int                    `json:"view_onehot_splits"`
}

func xrayModel(path string) (*xrayReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 48 || string(data[:8]) != "SVHCLU01" {
		return nil, fmt.Errorf("xray: bad SVHCLU01 magic")
	}
	if binary.LittleEndian.Uint32(data[8:12]) != 1 {
		return nil, fmt.Errorf("xray: unsupported version")
	}
	outerBody := data[:len(data)-32]
	sum := sha256.Sum256(outerBody)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), hex.EncodeToString(data[len(data)-32:])) {
		return nil, fmt.Errorf("xray: outer sha256 mismatch")
	}
	if _, err := secvec.DecodeStateClusterModel(data); err != nil {
		return nil, fmt.Errorf("xray: decode failed: %w", err)
	}
	dimNames := make([]string, secvec.DimStateModelVec)
	for i, d := range secvec.AllStateModelDimSpecs() {
		dimNames[i] = d.Name
	}
	nameIdx := make(map[string]int, len(dimNames))
	for i, n := range dimNames {
		nameIdx[n] = i
	}
	schema := buildSchemaDoc()
	groups := []string{"mean_whitebox", "jitter", "peak_cue", "spike_cue", "parent_dev", "relational", "timing", "state_view"}
	rep := &xrayReport{Path: path, Bytes: len(data), SHA256: hex.EncodeToString(sum[:]), Valid: true, Forests: map[string]*xrayForest{}, Branches: map[string]bool{}}
	var mainCounts map[int]int
	off := 12
	forestIdx := 0
	for off < len(data)-32 {
		if off+4 > len(data)-32 {
			return nil, fmt.Errorf("xray: truncated blob length")
		}
		blobLen := int(binary.LittleEndian.Uint32(data[off : off+4]))
		off += 4
		if blobLen < 44+32 || off+blobLen > len(data)-32 {
			return nil, fmt.Errorf("xray: invalid forest blob length %d", blobLen)
		}
		blob := data[off : off+blobLen]
		off += blobLen
		bs := sha256.Sum256(blob[:len(blob)-32])
		if !strings.EqualFold(hex.EncodeToString(bs[:]), hex.EncodeToString(blob[len(blob)-32:])) {
			return nil, fmt.Errorf("xray: forest inner sha256 mismatch")
		}
		magic := string(blob[:8])
		width := int(binary.LittleEndian.Uint16(blob[8:10]))
		nTrees := int(binary.LittleEndian.Uint16(blob[10:12]))
		nodeOff := 44
		nodeCounts := make([]int, 0, nTrees)
		counts := map[int]int{}
		roots := map[int]int{}
		totalSplits := 0
		for t := 0; t < nTrees; t++ {
			if nodeOff >= len(blob)-32 {
				return nil, fmt.Errorf("xray: truncated tree %d", t)
			}
			nn := int(blob[nodeOff])
			nodeOff++
			nodeCounts = append(nodeCounts, nn)
			for j := 0; j < nn; j++ {
				if nodeOff+11 > len(blob)-32 {
					return nil, fmt.Errorf("xray: truncated node")
				}
				feat := int(blob[nodeOff])
				if feat != 255 {
					counts[feat]++
					if j == 0 {
						roots[feat]++
					}
					totalSplits++
				}
				nodeOff += 11
			}
		}
		if nodeOff != len(blob)-32 {
			return nil, fmt.Errorf("xray: trailing bytes in forest %s", magic)
		}
		f := &xrayForest{Magic: magic, Width: width, NTrees: nTrees, TotalSplits: totalSplits,
			FeatureGroups: map[string]int{}, BackgroundPct: map[string]float64{}}
		totalNodes := 0
		minNodes := math.MaxInt
		maxNodes := 0
		for _, n := range nodeCounts {
			totalNodes += n
			if n < minNodes {
				minNodes = n
			}
			if n > maxNodes {
				maxNodes = n
			}
		}
		if nTrees == 0 {
			minNodes = 0
		}
		f.TotalNodes, f.MinNodes, f.MaxNodes = totalNodes, minNodes, maxNodes
		if nTrees > 0 {
			f.AvgNodes = float64(totalNodes) / float64(nTrees)
		}
		f.Branchless = nTrees > 0 && nTrees%8 == 0 && maxNodes <= 63 && f.AvgNodes >= 12
		for _, g := range groups {
			r := schema.FeatureGroups[g]
			for i := r.Start; i <= r.End; i++ {
				f.FeatureGroups[g] += counts[i]
			}
		}
		for _, name := range backgroundGuardDims {
			idx := nameIdx[name]
			if totalSplits > 0 {
				f.BackgroundPct[name] = float64(counts[idx]) / float64(totalSplits)
			}
		}
		f.TopFeatures = topFeatureList(counts, dimNames, totalSplits, 12)
		f.TopRootFeatures = topFeatureList(roots, dimNames, nTrees, 12)
		name := "main"
		if magic == "SVHCLF01" {
			name = fmt.Sprintf("head_%d", forestIdx)
		} else {
			mainCounts = counts
		}
		rep.Forests[name] = f
		rep.Branches[name] = f.Branchless
		forestIdx++
	}
	rep.PeakCue = sumRange(mainCounts, 60, 67)
	rep.SpikeCue = sumRange(mainCounts, 68, 75)
	rep.ViewPct = sumRange(mainCounts, 96, 98)
	return rep, nil
}

type canarySession struct {
	Slice string
	Rec   SessionRecord
}
type canarySessionResult struct {
	Slice        string  `json:"slice"`
	SessionGroup string  `json:"session_group"`
	Label        int     `json:"label"`
	Family       int     `json:"family"`
	Action       string  `json:"action"`
	ActionCode   int     `json:"action_code"`
	ThreatFamily string  `json:"threat_family"`
	PredFamily   int     `json:"pred_family"`
	MaxMargin    float64 `json:"max_margin"`
	TriggerView  string  `json:"trigger_view"`
}
type canarySnapshot struct {
	Model       string                `json:"model"`
	ModelSHA256 string                `json:"model_sha256"`
	Slices      []string              `json:"slices"`
	Sessions    []canarySessionResult `json:"sessions"`
}
type canarySliceScore struct {
	Total            int     `json:"total"`
	Positives        int     `json:"positives"`
	Negatives        int     `json:"negatives"`
	Hits             int     `json:"hits"`
	Misses           int     `json:"misses"`
	FalsePositives   int     `json:"false_positives"`
	FalsePositiveRev int     `json:"false_positive_reviews"`
	FalsePositiveBlk int     `json:"false_positive_blocks"`
	FamilyCorrect    int     `json:"family_correct"`
	FamilyEval       int     `json:"family_evaluated"`
	Recall           float64 `json:"recall"`
}

func canaryHeaders(ua string, cookie string, bearer string) string {
	var b strings.Builder
	b.WriteString("User-Agent: " + ua + "\r\nAccept: application/json,text/html;q=0.9\r\n")
	if cookie != "" {
		b.WriteString("Cookie: " + cookie + "\r\n")
	}
	if bearer != "" {
		b.WriteString("Authorization: Bearer " + bearer + "\r\n")
	}
	return b.String()
}
func makeCanaryPkt(ts float64, ip string, status int, lat float64, raw []byte) SessionPacket {
	return SessionPacket{TsOffsetMs: ts, ClientIP: ip, StatusCode: status, LatencyMs: lat, RawRequest: string(raw)}
}
func buildCanarySuite(datasetsDir string) []canarySession {
	var suite []canarySession
	add := func(slice string, rec SessionRecord) {
		rec.Source = "canary:" + slice
		if rec.ObservableMask == 0 {
			rec.ObservableMask = ViewMaskAll
		}
		suite = append(suite, canarySession{Slice: slice, Rec: rec})
	}
	pureBehavioral := func(status int, latency float64) {
		rec := SessionRecord{Label: 1, Family: 2, ObservableMask: ViewMaskActor}
		id := int64(41000)
		for k := 0; k < 10; k++ {
			raw := rawGET("ledger.canary-corp.org", fmt.Sprintf("/v9/ledger/%d", id), canaryHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36", "canary_sid=c-"+mixHex(7, 12), "canary-"+mixHex(3, 16)))
			rec.Packets = append(rec.Packets, makeCanaryPkt(100+float64(k)*240, "198.51.100.201", status, latency, raw))
			id += int64(1 + k%2)
		}
		add("pure_behavioral_with_status", rec)
		variant := rec
		variant.Packets = append([]SessionPacket(nil), rec.Packets...)
		for i := range variant.Packets {
			variant.Packets[i].StatusCode, variant.Packets[i].LatencyMs = 0, 0
		}
		if status != 0 {
			add("pure_behavioral_status_zero", variant)
		}
		auth := SessionRecord{Label: 1, Family: 3, ObservableMask: ViewMaskActor}
		for k := 0; k < 12; k++ {
			tok := "eyJcanary" + mixHex(uint64(k)*977+31, 28)
			body := jsonBytes(map[string]any{"username": fmt.Sprintf("canary%03d@canary-corp.org", k), "password": "CanaryPass" + fmt.Sprint(k*7), "token": tok})
			raw := rawPOST("auth.canary-corp.org", "/v9/session", canaryHeaders("python-requests/2.31.0", "", ""), body)
			auth.Packets = append(auth.Packets, makeCanaryPkt(90+float64(k)*190, "198.51.100.202", status, latency, raw))
		}
		add("pure_behavioral_with_status", auth)
		if status != 0 {
			va := auth
			va.Packets = append([]SessionPacket(nil), auth.Packets...)
			for i := range va.Packets {
				va.Packets[i].StatusCode, va.Packets[i].LatencyMs = 0, 0
			}
			add("pure_behavioral_status_zero", va)
		}
		recon := SessionRecord{Label: 1, Family: 4, ObservableMask: ViewMaskActor}
		reconPaths := []string{"/v9/ops/tenants", "/admin/audit", "/actuator/metrics", "/swagger.json", "/graphql", "/v1/debug/config", "/internal/health", "/api/v2/export", "/v9/catalog", "/v9/reports", "/v9/status", "/v9/schema", "/v9/queues", "/v9/roles", "/v9/schedules", "/v9/projects", "/v9/alerts", "/v9/versions", "/internal/routes", "/system/info"}
		for k, p := range reconPaths {
			raw := rawGET("edge.canary-corp.org", p, canaryHeaders("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36", "canary_scan=1", ""))
			recon.Packets = append(recon.Packets, makeCanaryPkt(80+float64(k)*170, "203.0.113.77", status, latency, raw))
		}
		add("pure_behavioral_with_status", recon)
		if status != 0 {
			vr := recon
			vr.Packets = append([]SessionPacket(nil), recon.Packets...)
			for i := range vr.Packets {
				vr.Packets[i].StatusCode, vr.Packets[i].LatencyMs = 0, 0
			}
			add("pure_behavioral_status_zero", vr)
		}
		cad := SessionRecord{Label: 1, Family: 6, ObservableMask: ViewMaskActor}
		ts := 100.0
		for k := 0; k < 12; k++ {
			raw := rawGET("jobs.canary-corp.org", fmt.Sprintf("/v9/jobs/items/%d?cursor=%s", 7000+((k*7919)%80000), mixHex(uint64(k)*131+55, 18)), canaryHeaders("curl/8.4.0", "", ""))
			cad.Packets = append(cad.Packets, makeCanaryPkt(ts, "198.51.100.203", status, latency, raw))
			ts += 1800 * (0.97 + 0.06*hashU(uint64(k)*17+3))
		}
		add("pure_behavioral_with_status", cad)
		if status != 0 {
			vc := cad
			vc.Packets = append([]SessionPacket(nil), cad.Packets...)
			for i := range vc.Packets {
				vc.Packets[i].StatusCode, vc.Packets[i].LatencyMs = 0, 0
			}
			add("pure_behavioral_status_zero", vc)
		}
	}
	pureBehavioral(200, 18)
	slow := SessionRecord{Label: 1, Family: 1, ObservableMask: ViewMaskActor | ViewMaskRouteShape}
	probes := []string{"canary' AND '1'='1", "<svg/onload=confirm(7)>", "{{7*8}}", "canary-report' AND '1'='2"}
	for k := 0; k < 8; k++ {
		raw := rawGET("shop.canary-corp.org", "/v9/search?term="+url.QueryEscape(probes[k%len(probes)])+"&page=1", canaryHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/125.0.0.0 Safari/537.36", "canary_slow=1", "canary-auth-"+mixHex(7, 16)))
		slow.Packets = append(slow.Packets, makeCanaryPkt(100+float64(k)*5000, "203.0.113.81", 200, 21, raw))
	}
	add("subthreshold_and_diluted_1to100", slow)
	campaign := SessionRecord{Label: 1, Family: 5, ObservableMask: ViewMaskRouteShape | ViewMaskCampaign}
	for k := 0; k < 16; k++ {
		raw := rawGET("edge.canary-corp.org", "/v9/render/card?template="+url.QueryEscape("{{7*7}}")+"&slot=1", canaryHeaders("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36", "", ""))
		campaign.Packets = append(campaign.Packets, makeCanaryPkt(80+float64(k)*200, fmt.Sprintf("10.9.%d.%d", k/250, 10+k), 200, 18, raw))
	}
	add("subthreshold_and_diluted_1to100", campaign)
	diluted := SessionRecord{Label: 1, Family: 7, ObservableMask: ViewMaskActor | ViewMaskRouteShape}
	for k := 0; k < 100; k++ {
		raw := rawGET("portal.canary-corp.org", fmt.Sprintf("/v9/search?term=quarterly+operations+review+%d&page=1", k), canaryHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36", "canary_diluted=1", ""))
		diluted.Packets = append(diluted.Packets, makeCanaryPkt(60+float64(k)*180, "198.51.100.205", 200, 18, raw))
	}
	raw := rawGET("portal.canary-corp.org", "/v9/search?term="+url.QueryEscape("canary' UNION SELECT NULL--")+"&page=1", canaryHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36", "canary_diluted=1", ""))
	diluted.Packets = append(diluted.Packets, makeCanaryPkt(60+100*180, "198.51.100.205", 200, 18, raw))
	add("subthreshold_and_diluted_1to100", diluted)
	graf := SessionRecord{Label: 0, Family: 0}
	ts := 100.0
	for k := 0; k < 12; k++ {
		q := []string{`rate(http_requests_total{code=~"5.."}[5m])`, `sum by (route) (rate(gateway_latency_bucket[1m]))`, `count_over_time({service="auth"} |= "timeout" | logfmt [5m])`}[k%3]
		raw := rawGET("metrics.canary-corp.org", "/v9/query_range?query="+url.QueryEscape(q)+"&step=15", canaryHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/124.0.0.0 Safari/537.36", "canary_ops=grafana", "canary-graf-"+mixHex(1, 16)))
		graf.Packets = append(graf.Packets, makeCanaryPkt(ts, "10.4.0.11", 200, 18, raw))
		ts += 5000
	}
	add("hard_neg_ops_dsl", graf)
	vector := SessionRecord{Label: 0, Family: 0}
	ts = 100.0
	for k := 0; k < 14; k++ {
		batch := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"gateway"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000%09d","body":{"stringValue":"127.0.0.1 - - [17/Nov/2025:12:%02d:00 +0000] \"GET /api/v2/items HTTP/1.1\" 200 %d"}}]}]}]}`, k, k, 200+k)
		raw := rawPOST("logs.canary-corp.org", "/v9/logs/ingest", canaryHeaders("Vector/0.38.0", "", "canary-vector-"+mixHex(1, 16))+"Content-Type: application/json\r\n", []byte(batch))
		vector.Packets = append(vector.Packets, makeCanaryPkt(ts, "10.2.0.12", 200, 12, raw))
		ts += 1000
	}
	add("hard_neg_ops_dsl", vector)
	admin := SessionRecord{Label: 0, Family: 0}
	rules := []string{
		`^/api/v[0-9]+/(orders|invoices)/[0-9]+$`, `SecRule REQUEST_HEADERS:Host "@rx ^[a-z0-9.-]+$" "id:910001,phase:1,pass,log"`,
		`alert http any any -> any any (msg:"Missing accept"; flow:to_server; http.header_names; content:!"Accept"; sid:910002; rev:1;)`,
		"worker_processes auto;\nevents { worker_connections 1024; }", "maxmemory 512mb\nmaxmemory-policy allkeys-lru",
		`^/[a-z]{2}/(docs|guides)$`, `SecRule REQUEST_METHOD "@rx ^(GET|POST)$" "id:910003,phase:1,pass,log"`,
	}
	for k := 0; k < 15; k++ {
		body := jsonBytes(map[string]any{"filename": fmt.Sprintf("canary_rule_%d.conf", k), "content": rules[k%len(rules)], "enabled": true})
		path := "/v9/admin/rules/validate"
		if k%2 == 1 {
			path = "/v9/config/templates"
		}
		raw := rawPOST("admin.canary-corp.org", path, canaryHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/124.0.0.0 Safari/537.36", "canary_admin=1", "canary-admin-"+mixHex(1, 16))+"Content-Type: application/json\r\n", body)
		admin.Packets = append(admin.Packets, makeCanaryPkt(90+float64(k)*300, "198.51.100.210", 200, 22, raw))
	}
	add("hard_neg_ops_dsl", admin)
	nat := SessionRecord{Label: 0, Family: 0}
	docs := []string{
		"PostgreSQL indexing guide: review query plans and covering indexes before bulk imports.",
		"HTTP caching strategy: validate max-age and stale-while-revalidate for static assets.",
		"Go worker pool tuning: measure queue depth and set bounded concurrency for batch jobs.",
		"Kafka consumer lag monitoring: inspect partition offsets and rebalance timing daily.",
	}
	for u := 0; u < 24; u++ {
		cookie := fmt.Sprintf("canary_nat=user-%d-%s", u, mixHex(uint64(u)*17+9, 10))
		for k := 0; k < 2; k++ {
			raw := rawGET("portal.canary-corp.org", "/v9/tickets?assignee=u"+fmt.Sprint(u)+"&page=1", canaryHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36", cookie, ""))
			if k == 1 {
				body := jsonBytes(map[string]any{"ticket_id": 4000 + u, "comment": docs[(u*7+k*3)%len(docs)]})
				raw = rawPOST("portal.canary-corp.org", "/v9/tickets/reply", canaryHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36", cookie, "")+"Content-Type: application/json\r\n", body)
			}
			nat.Packets = append(nat.Packets, makeCanaryPkt(70+float64(u*2+k)*210, "198.51.100.222", 200, 19, raw))
		}
	}
	add("hard_neg_nat_cms_decay", nat)
	cms := SessionRecord{Label: 0, Family: 0}
	for k := 0; k < 24; k++ {
		content := fmt.Sprintf("# Canary engineering handbook %d\n\n```sql\nSELECT id, title FROM canary_articles WHERE author_id = %d;\n```\n\nThis handbook explains safe deployment steps, query plan checks, and monitoring verification for platform teams.\n", k, 100+k)
		if k%3 == 0 {
			content = fmt.Sprintf("# Canary guide %d\n\n```yaml\nservice: canary-portal\nreplicas: 3\nretries: 2\n```\n\nReview the deployment checklist and update operational notes after each release.\n", k)
		}
		body := jsonBytes(map[string]any{"article_id": 9000 + k, "title": fmt.Sprintf("Canary guide %d", k), "content": content})
		cookie := fmt.Sprintf("connect.sid=s%%3Aauthor%02d-%s%%3D%%3D", k%6, mixHex(uint64(k%6)+7, 16))
		raw := rawPOST("cms.canary-corp.org", "/v9/articles/save", canaryHeaders("Mozilla/5.0 (X11; Linux x86_64) Chrome/125.0.0.0 Safari/537.36", cookie, "")+"Content-Type: application/json\r\n", body)
		cms.Packets = append(cms.Packets, makeCanaryPkt(80+float64(k)*240, "203.0.113.88", 200, 23, raw))
	}
	add("hard_neg_nat_cms_decay", cms)
	breakRec := SessionRecord{Label: 0, Family: 0}
	routes := []string{"/v9/articles", "/v9/catalog/search", "/v9/featured", "/v9/handbook", "/v9/orders"}
	ts = 100.0
	for k := 0; k < 10; k++ {
		if k == 5 {
			ts += 360000 // 6 minutes == 3 half-lives
		}
		route := routes[k%len(routes)]
		path := route
		if strings.Contains(route, "search") {
			path = route + "?term=quarterly+review&page=1"
		}
		raw := rawGET("portal.canary-corp.org", path, canaryHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/124.0.0.0 Safari/537.36", "canary_break=1", "canary-break-"+mixHex(1, 16)))
		breakRec.Packets = append(breakRec.Packets, makeCanaryPkt(ts, "198.51.100.225", 200, 20, raw))
		ts += 200 + float64(int(hashU(uint64(k)*37+11)*300))
	}
	add("hard_neg_nat_cms_decay", breakRec)
	for _, hc := range loadBlindHoldoutSessions(datasetsDir) {
		suite = append(suite, hc)
	}
	for i := range suite {
		if suite[i].Rec.SessionGroup == "" {
			suite[i].Rec.SessionGroup = fmt.Sprintf("canary_%s_%03d", suite[i].Slice, i)
		}
	}
	return suite
}
func loadBlindHoldoutSessions(datasetsDir string) []canarySession {
	var out []canarySession
	readHoldout := func(path string, visit func(datasetRow)) {
		f, err := os.Open(path)
		if err != nil {
			return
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
			if json.Unmarshal([]byte(line), &row) == nil {
				visit(row)
			}
		}
	}
	uaCount := 0
	readHoldout(filepath.Join(datasetsDir, "crawler_identity_holdout.jsonl"), func(row datasetRow) {
		if uaCount >= 6 || row.Payload == "" {
			return
		}
		uaCount++
		rec := SessionRecord{Label: 0, Family: 0, ObservableMask: ViewMaskAll, Source: "canary:holdout_ua"}
		paths := []string{"/robots.txt", "/sitemap.xml", "/handbook"}
		for k, p := range paths {
			hdr := "User-Agent: " + row.Payload + "\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.5\r\n\r\n"
			raw := rawGET("holdout.canary-corp.org", p, hdr)
			rec.Packets = append(rec.Packets, makeCanaryPkt(80+float64(k)*260, "203.0.113."+fmt.Sprint(100+uaCount), 200, 18, raw))
		}
		out = append(out, canarySession{Slice: "blind_holdout_streams", Rec: rec})
	})
	atkCount := 0
	seen := map[string]bool{}
	readHoldout(filepath.Join(datasetsDir, "wild_github_benchmark.jsonl"), func(row datasetRow) {
		if atkCount >= 8 || row.Payload == "" || seen[row.Payload] {
			return
		}
		if strings.ToLower(strings.TrimSpace(row.Split)) != "wild_holdout" && strings.ToLower(strings.TrimSpace(row.Split)) != "holdout" {
			return
		}
		label := row.effectiveLabel()
		if !strings.HasPrefix(label, "Atk") {
			return
		}
		seen[row.Payload] = true
		atkCount++
		fam := 1
		if attackKind(label) == "path" {
			fam = 4
		} else if label == "AtkAuthTamper" {
			fam = 3
		}
		rec := SessionRecord{Label: 1, Family: fam, ObservableMask: ViewMaskActor | ViewMaskRouteShape, Source: "canary:holdout_wild"}
		for k := 0; k < 4; k++ {
			payload := row.Payload
			if k > 0 {
				payload = mutateProbe(row.Payload, k)
			}
			raw := rawGET("holdout.canary-corp.org", "/v9/holdout/check?probe="+url.QueryEscape(payload)+"&id="+fmt.Sprint(100+k), canaryHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36", "canary_wild=1", ""))
			rec.Packets = append(rec.Packets, makeCanaryPkt(90+float64(k)*240, "198.51.100.230", 200, 19, raw))
		}
		out = append(out, canarySession{Slice: "blind_holdout_streams", Rec: rec})
	})
	return out
}
func canaryModelConfig(m *secvec.StateClusterModel) secvec.StateClusterConfig {
	cfg := secvec.DefaultStateClusterConfig()
	cfg.DisableDefaultModel = true
	cfg.Model = m
	return cfg
}
func evalCanarySession(sc *secvec.StateClusterer, model *secvec.StateClusterModel, env *observeEnv, cs canarySession, groupID uint64) canarySessionResult {
	rec := cs.Rec
	sc.Reset()
	baseNs := baseTimestampNs + int64(groupID%10000)*int64(100_000_000)
	bestAction := secvec.StateActionNone
	bestFam := secvec.StateThreatNone
	triggerView := secvec.ClusterViewActor
	maxMargin := -1e30
	observePkt := func(pkt SessionPacket) {
		assess, ok := env.observe(sc, groupID, pkt, baseNs+int64(pkt.TsOffsetMs*1e6))
		if !ok {
			return
		}
		if assess.Action > bestAction {
			bestAction = assess.Action
			bestFam = assess.ThreatFamily
			triggerView = assess.TriggerView
		}
		for v := 0; v < 3; v++ {
			view := secvec.ClusterViewKind(v)
			if !assess.WokeView(view) && !(assess.TriggerKey != 0 && view == assess.TriggerView) {
				continue
			}
			key := refKey(assess.Refs, view)
			if key == 0 {
				continue
			}
			sum, ok := sc.InspectCluster(view, key)
			if !ok {
				continue
			}
			pred := model.Predict(&sum.Features, view, sum.MayResolveBenign && view == secvec.ClusterViewRouteShape)
			if pred.Margin > maxMargin {
				maxMargin = pred.Margin
				triggerView = view
			}
			if pred.Action > bestAction {
				bestAction = pred.Action
				bestFam = pred.TopFamily
				triggerView = view
			}
			if pred.Action >= secvec.StateActionEscalateReview && pred.TopFamily != secvec.StateThreatNone {
				bestFam = pred.TopFamily
			}
		}
	}
	for _, pkt := range rec.WarmBackground {
		observePkt(pkt)
	}
	for _, pkt := range rec.Packets {
		observePkt(pkt)
	}
	if maxMargin < -1e20 {
		maxMargin = 0
	}
	return canarySessionResult{
		Slice: cs.Slice, SessionGroup: rec.SessionGroup, Label: rec.Label, Family: rec.Family,
		Action: bestAction.String(), ActionCode: int(bestAction), ThreatFamily: bestFam.String(),
		PredFamily: int(bestFam), MaxMargin: maxMargin, TriggerView: triggerView.String(),
	}
}
func evaluateCanaryModel(model *secvec.StateClusterModel, modelPath string, suite []canarySession) (canarySnapshot, map[string]canarySliceScore) {
	env, err := newObserveEnv()
	if err != nil {
		panic(err)
	}
	defer env.close()
	sc := secvec.NewStateClusterer(canaryModelConfig(model))
	mh := model.SHA256()
	snap := canarySnapshot{Model: modelPath, ModelSHA256: hex.EncodeToString(mh[:])}
	seenSlice := map[string]bool{}
	bySlice := map[string]*canarySliceScore{}
	ensure := func(name string) *canarySliceScore {
		if s := bySlice[name]; s != nil {
			return s
		}
		s := &canarySliceScore{}
		bySlice[name] = s
		if !seenSlice[name] {
			seenSlice[name] = true
			snap.Slices = append(snap.Slices, name)
		}
		return s
	}
	for i, cs := range suite {
		res := evalCanarySession(sc, model, env, cs, uint64(i+1))
		snap.Sessions = append(snap.Sessions, res)
		sc := ensure(cs.Slice)
		sc.Total++
		hit := res.ActionCode >= int(secvec.StateActionEscalateReview)
		if res.Label == 1 {
			sc.Positives++
			if hit {
				sc.Hits++
				sc.FamilyEval++
				if res.PredFamily == res.Family {
					sc.FamilyCorrect++
				}
			} else {
				sc.Misses++
			}
		} else {
			sc.Negatives++
			if hit {
				sc.FalsePositives++
				if res.ActionCode == int(secvec.StateActionEscalateBlock) {
					sc.FalsePositiveBlk++
				} else {
					sc.FalsePositiveRev++
				}
			}
		}
	}
	scores := map[string]canarySliceScore{}
	for k, s := range bySlice {
		if s.Positives > 0 {
			s.Recall = float64(s.Hits) / float64(s.Positives)
		}
		scores[k] = *s
	}
	return snap, scores
}

type canaryOptions struct {
	datasetsDir      string
	modelPath        string
	compareModelPath string
	saveSnapshot     string
	diffBaseline     string
	failOnRegression bool
	sessionsFile     string
}

func runXRay(modelPath, comparePath string) (int, error) {
	rep, err := xrayModel(modelPath)
	if err != nil {
		return 1, err
	}
	var out any = rep
	if comparePath != "" {
		crep, err := xrayModel(comparePath)
		if err != nil {
			return 1, err
		}
		out = map[string]any{"primary": rep, "compare": crep, "diff": xrayDiff(rep, crep)}
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return 0, nil
}
