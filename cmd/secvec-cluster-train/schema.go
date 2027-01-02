//go:build minirehs_regions

// Command secvec-cluster-train composes deterministic multi-packet session
// streams and extracts the 104d stateful secondary analysis corpus.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/yaklang/secvec"
	"math"
	"net/url"
	"os"
	"strings"
)

const (
	StateRowBytes  = 16 + 4*secvec.DimStateModelVec // 432 bytes
	GoldenRowBytes = 440
	SplitTrain     = 0
	SplitCal       = 1
	SplitVal       = 2
	SplitCFOOD     = 3
)

// Row flag layout (uint8 at row[3]). These are serialized into schema.json so
// the Python trainer never shares implicit magic numbers with Go.
const (
	RowFlagMayResolveBenign uint8 = 1 << 0 // 1
	RowFlagViewShift        uint8 = 1      // view field starts at bit 1
	RowFlagViewMask         uint8 = 3 << 1 // 6
	RowFlagRequestOnly      uint8 = 1 << 3 // 8: StatusCode == 0
	RowFlagWarmTable        uint8 = 1 << 4 // 16: pre-warmed parent baseline
	RowFlagPureBehavioral   uint8 = 1 << 5 // 32: zero syntax-probe session
	RowFlagEarlyHorizon     uint8 = 1 << 6 // 64: first 3 wakeups or count <= 6
)
const (
	ViewMaskActor      uint8 = 1 << uint8(secvec.ClusterViewActor)
	ViewMaskRouteShape uint8 = 1 << uint8(secvec.ClusterViewRouteShape)
	ViewMaskCampaign   uint8 = 1 << uint8(secvec.ClusterViewCampaign)
	ViewMaskAll        uint8 = ViewMaskActor | ViewMaskRouteShape | ViewMaskCampaign
)
const baseTimestampNs int64 = int64(1_700_000_000_000) * int64(1_000_000)

// SessionPacket is one auditable raw HTTP (or payload-only) packet in a
// composed multi-packet session.
type SessionPacket struct {
	TsOffsetMs   float64 `json:"ts_offset_ms"`
	ClientIP     string  `json:"client_ip,omitempty"`
	StatusCode   int     `json:"status_code"`
	LatencyMs    float64 `json:"latency_ms"`
	RawRequest   string  `json:"raw_request,omitempty"`
	RawReq       string  `json:"raw_req,omitempty"`
	RawResponse  string  `json:"raw_response,omitempty"`
	AttackFamily int     `json:"attack_family,omitempty"`
	TLSProfile   int     `json:"tls_profile,omitempty"`
	PayloadOnly  bool    `json:"payload_only,omitempty"`
}

func (p SessionPacket) rawReq() string {
	if p.RawRequest != "" {
		return p.RawRequest
	}
	return p.RawReq
}

// SessionRecord is one auditable composed session; extraction is a pure
// streaming function of these records.
type SessionRecord struct {
	SessionGroup   string          `json:"session_group"`
	Source         string          `json:"source,omitempty"`
	Label          int             `json:"label"`
	Family         int             `json:"family"`
	ObservableMask uint8           `json:"observable_mask"`
	WarmBackground []SessionPacket `json:"warm_background,omitempty"`
	Packets        []SessionPacket `json:"packets"`
}

// GroupMetaRecord is the groups.jsonl sidecar keyed by GroupID -> SessionGroup.
type GroupMetaRecord struct {
	GroupID        uint64 `json:"group_id"`
	SessionGroup   string `json:"session_group"`
	SourceGroup    string `json:"source_group"`
	TemplateGroup  string `json:"template_group"`
	Quadrant       string `json:"quadrant"`
	Split          int    `json:"split"`
	Label          int    `json:"label"`
	Family         int    `json:"family"`
	RequestOnly    bool   `json:"request_only"`
	WarmTable      bool   `json:"warm_table"`
	PureBehavioral bool   `json:"pure_behavioral"`
	EnableDecay    bool   `json:"enable_decay"`
}
type familyDoc struct {
	Index      int    `json:"index"`
	Name       string `json:"name"`
	SignalFlag uint16 `json:"signal_flag"`
}
type featureRange struct {
	Start int `json:"start"`
	End   int `json:"end"` // inclusive
}
type schemaDoc struct {
	Width              int                                            `json:"width"`
	ActiveWidth        int                                            `json:"active_width"`
	RowBytes           int                                            `json:"row_bytes"`
	GoldenBytes        int                                            `json:"golden_bytes"`
	Splits             map[string]int                                 `json:"splits"`
	RowFlags           map[string]int                                 `json:"row_flags"`
	Views              map[string]int                                 `json:"views"`
	FeatureGroups      map[string]featureRange                        `json:"feature_groups"`
	BackgroundGuardDim []string                                       `json:"background_guard_dims"`
	Dims               [secvec.DimStateModelVec]secvec.ClusterDimSpec `json:"dims"`
	Families           []familyDoc                                    `json:"families"`
}

var backgroundGuardDims = []string{
	"cluster_mean_auth_presence",
	"cluster_mean_header_count_log",
	"cluster_volume_log",
	"cluster_iat_mean_log",
	"cluster_mean_focus_loc_role",
	"cluster_mean_param_count_log",
	"cluster_mean_biz_content_io",
}

func buildSchemaDoc() schemaDoc {
	families := make([]familyDoc, 0, secvec.NumStateThreatFamilies)
	for i := 1; i <= secvec.NumStateThreatFamilies; i++ {
		f := secvec.StateThreatFamily(i)
		families = append(families, familyDoc{Index: i, Name: f.String(), SignalFlag: uint16(f.SignalFlag())})
	}
	return schemaDoc{
		Width:       secvec.DimStateModelVec,
		ActiveWidth: secvec.DimStateModelActive,
		RowBytes:    StateRowBytes,
		GoldenBytes: GoldenRowBytes,
		Splits: map[string]int{
			"train": SplitTrain, "cal": SplitCal, "val": SplitVal, "cf_ood": SplitCFOOD,
		},
		RowFlags: map[string]int{
			"may_resolve_benign": 1,
			"view_shift":         1,
			"view_mask":          6,
			"request_only":       8,
			"warm_table":         16,
			"pure_behavioral":    32,
			"early_horizon":      64,
		},
		Views: map[string]int{
			"actor":       int(secvec.ClusterViewActor),
			"route_shape": int(secvec.ClusterViewRouteShape),
			"campaign":    int(secvec.ClusterViewCampaign),
		},
		FeatureGroups: map[string]featureRange{
			"mean_whitebox": {Start: 0, End: 43},
			"jitter":        {Start: 44, End: 59},
			"peak_cue":      {Start: 60, End: 67},
			"spike_cue":     {Start: 68, End: 75},
			"parent_dev":    {Start: 76, End: 79},
			"relational":    {Start: 80, End: 92},
			"timing":        {Start: 93, End: 95},
			"state_view":    {Start: 96, End: 98},
		},
		BackgroundGuardDim: append([]string(nil), backgroundGuardDims...),
		Dims:               secvec.AllStateModelDimSpecs(),
		Families:           families,
	}
}
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
func rowView(flags uint8) secvec.ClusterViewKind {
	return secvec.ClusterViewKind((flags & RowFlagViewMask) >> RowFlagViewShift)
}
func packStateRow(split int, label, family uint8, flags uint8, count uint32, groupID uint64, vec *secvec.StateModelVector, dst []byte) []byte {
	var row [StateRowBytes]byte
	row[0] = byte(split)
	row[1] = label
	row[2] = family
	row[3] = flags
	binary.LittleEndian.PutUint32(row[4:8], count)
	binary.LittleEndian.PutUint64(row[8:16], groupID)
	for i := 0; i < secvec.DimStateModelVec; i++ {
		binary.LittleEndian.PutUint32(row[16+4*i:], math.Float32bits(vec[i]))
	}
	return append(dst, row[:]...)
}
func xrayDiff(a, b *xrayReport) map[string]any {
	d := map[string]any{}
	for name, fa := range a.Forests {
		fb := b.Forests[name]
		if fb == nil {
			continue
		}
		d[name] = map[string]any{"nodes_a": fa.TotalNodes, "nodes_b": fb.TotalNodes, "avg_a": fa.AvgNodes, "avg_b": fb.AvgNodes, "max_a": fa.MaxNodes, "max_b": fb.MaxNodes, "branchless_a": fa.Branchless, "branchless_b": fb.Branchless, "peak_cue_a": fa.FeatureGroups["peak_cue"], "peak_cue_b": fb.FeatureGroups["peak_cue"], "spike_cue_a": fa.FeatureGroups["spike_cue"], "spike_cue_b": fb.FeatureGroups["spike_cue"]}
	}
	return d
}
func topFeatureList(counts map[int]int, names []string, denom, limit int) []xrayFeatureStat {
	type kv struct{ idx, n int }
	var list []kv
	for idx, n := range counts {
		if n > 0 && idx >= 0 && idx < len(names) {
			list = append(list, kv{idx, n})
		}
	}
	for i := 0; i < len(list); i++ {
		for j := i + 1; j < len(list); j++ {
			if list[j].n > list[i].n || (list[j].n == list[i].n && list[j].idx < list[i].idx) {
				list[i], list[j] = list[j], list[i]
			}
		}
	}
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]xrayFeatureStat, 0, len(list))
	for _, it := range list {
		st := xrayFeatureStat{Index: it.idx, Name: names[it.idx], Splits: it.n}
		if denom > 0 {
			st.Fraction = float64(it.n) / float64(denom)
		}
		out = append(out, st)
	}
	return out
}
func sumRange(counts map[int]int, lo, hi int) int {
	n := 0
	for i := lo; i <= hi; i++ {
		n += counts[i]
	}
	return n
}
func diffSnapshots(base, cur canarySnapshot) snapshotDiff {
	var d snapshotDiff
	baseBy := map[string]canarySessionResult{}
	for _, s := range base.Sessions {
		baseBy[s.SessionGroup] = s
	}
	for _, c := range cur.Sessions {
		b, ok := baseBy[c.SessionGroup]
		if !ok {
			continue
		}
		d.CommonSessions++
		baseHit := b.ActionCode >= int(secvec.StateActionEscalateReview)
		curHit := c.ActionCode >= int(secvec.StateActionEscalateReview)
		if c.Label == 1 {
			if !baseHit && curHit {
				d.FixedFN++
			}
			if baseHit && !curHit {
				d.LostHits++
			}
			if baseHit && curHit && b.PredFamily != c.PredFamily {
				d.FamilyDrift++
			}
		} else {
			if baseHit && !curHit {
				d.EliminatedFP++
			}
			if !baseHit && curHit {
				d.NewFP++
			}
			if c.ActionCode == int(secvec.StateActionEscalateBlock) &&
				b.ActionCode != int(secvec.StateActionEscalateBlock) {
				d.BenignBlocks++
			}
		}
	}
	return d
}

type snapshotDiff struct {
	FixedFN        int `json:"FixedFN"`
	EliminatedFP   int `json:"EliminatedFP"`
	LostHits       int `json:"LostHits"`
	NewFP          int `json:"NewFP"`
	BenignBlocks   int `json:"BenignBlocks"`
	FamilyDrift    int `json:"FamilyDrift"`
	CommonSessions int `json:"common_sessions"`
}

func gateStatus(reqOnly bool, status int, lat float64) (int, float64) {
	if reqOnly {
		return 0, 0
	}
	return status, lat
}
func (g *generator) prepareOpsDSL() {
	ws := new(secvec.HTTPRegionWorkspace)
	defer ws.Close()
	salt := scenarioSalt(0x0f5d51)
	try := func(raw []byte, meta secvec.ObserveMeta) bool {
		res, obs, err := g.d.ObserveResultInto(raw, g.cfg, nil, ws, secvec.HTTPInputComplete, meta)
		return err == nil && !res.Alert && res.Coverage.Complete && !res.ProtocolAnomaly &&
			obs.Envelope.Flags()&secvec.StateFlagMayResolveBenign != 0
	}
	promql := []string{
		`rate(http_requests_total{code=~"5.."}[5m])`,
		`sum by (route) (rate(gateway_latency_bucket[1m]))`,
		`histogram_quantile(0.95, sum(rate(api_request_duration_seconds_bucket[5m])) by (le))`,
		`count_over_time({service="auth"} |= "timeout" | logfmt [5m])`,
		`up{job="api-gateway"}`,
		`sum(rate(node_cpu_seconds_total{mode!="idle"}[5m])) by (instance)`,
		`avg_over_time(queue_depth{queue="billing"}[10m])`,
		`increase(http_requests_total{status="200"}[15m])`,
		`topk(5, sum by (service) (rate(request_count[1m])))`,
		`{namespace="checkout"} | json | level="error" | count_over_time({namespace="checkout"} | json | level="error" [5m])`,
		`sum by (status) (rate(http_requests_total{method="GET"}[3m]))`,
		`rate(gateway_bytes_total{direction="out"}[5m])`,
		`max_over_time(worker_queue_seconds{pool="jobs"}[10m])`,
		`sum(rate(cache_hits_total{service="catalog"}[5m])) by (region)`,
		`count_over_time({app="worker"} | logfmt | level=~"warn|error" [10m])`,
		`avg by (zone) (rate(api_requests_total[5m]))`,
	}
	idx := 0
	for _, q := range promql {
		idx++
		path := "/api/v1/query_range?query=" + url.QueryEscape(q) + "&step=15&start=1700000000&end=1700003600"
		meta := secvec.ObserveMeta{RecordID: uint64(701000 + idx), TimestampNs: baseTimestampNs + int64(idx)*int64(1000_000_000), TenantSalt: salt, ClientAddr: ip4(10, 4, 0, 10+idx%8), StatusCode: 200, LatencyMs: 18}
		raw := rawGET("monitoring.example.com", path, clientHeaders(2, 0x71, idx%5, true))
		if try(raw, meta) {
			g.ops.promql = append(g.ops.promql, q)
		}
	}
	if len(g.ops.promql) < 6 {
		g.ops.promql = append(g.ops.promql, "up{job=\"api-gateway\"}", "sum(rate(http_requests_total[5m]))")
	}
	logs := make([]string, 0, len(promql))
	for i := 0; i < 16; i++ {
		svc := []string{"checkout", "catalog", "auth", "billing", "gateway", "worker"}[i%6]
		ip := fmt.Sprintf("10.2.%d.%d", i%5, 10+i)
		msg := fmt.Sprintf(`127.0.0.1 - - [17/Nov/2025:12:%02d:00 +0000] "GET /api/v2/items HTTP/1.1" 200 %d "-" "curl/8.4.0"`, i%60, 200+i*11)
		batch := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"%s"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000%09d","severityText":"INFO","body":{"stringValue":%q},"attributes":[{"key":"host.ip","value":{"stringValue":"%s"}}]}]}]}]}`, svc, 170000000+i, msg, ip)
		idx++
		meta := secvec.ObserveMeta{RecordID: uint64(702000 + idx), TimestampNs: baseTimestampNs + int64(idx)*int64(500_000_000), TenantSalt: salt, ClientAddr: ip4(10, 2, 0, 10+i%8), StatusCode: 200, LatencyMs: 12}
		headers := clientHeadersUA(0, 0x72, idx%5, true, "Vector/0.38.0") + "Content-Type: application/json\r\n"
		raw := rawPOST("logs.example.com", "/v1/logs/ingest", headers, []byte(batch))
		if try(raw, meta) {
			logs = append(logs, batch)
		}
	}
	if len(logs) == 0 {
		logs = append(logs, `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"gateway"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","severityText":"INFO","body":{"stringValue":"127.0.0.1 GET /api/v2/items HTTP/1.1 200"}}]}]}]}`)
	}
	g.ops.logs = logs
	ruleSeeds := []struct{ name, body string }{
		{"regex_orders.txt", `^/api/v[0-9]+/(orders|invoices)/[0-9]+$`},
		{"regex_account.txt", `^/account/(profile|settings|notifications)$`},
		{"crs_custom.conf", `SecRule REQUEST_HEADERS:Host "@rx ^[a-z0-9.-]+$" "id:900101,phase:1,pass,log"`},
		{"crs_headers.conf", `SecRule REQUEST_METHOD "@rx ^(GET|POST)$" "id:900102,phase:1,pass,log"`},
		{"suricata_custom.rules", `alert http any any -> any any (msg:"Missing accept header"; flow:to_server; http.header_names; content:!"Accept"; sid:900201; rev:1;)`},
		{"suricata_timeout.rules", `alert http any any -> any any (msg:"Slow upstream latency"; flow:to_client; http.stat_code; content:"200"; sid:900202; rev:1;)`},
		{"nginx.conf", "worker_processes auto;\nevents { worker_connections 1024; }\nhttp { include mime.types; keepalive_timeout 65; }"},
		{"nginx_proxy.conf", "proxy_http_version 1.1;\nproxy_set_header Host $host;\nproxy_read_timeout 60s;"},
		{"redis.conf", "maxmemory 512mb\nmaxmemory-policy allkeys-lru\nappendonly yes\nsave 900 1"},
		{"redis_cache.conf", "timeout 300\ntcp-keepalive 300\nlazyfree-lazy-eviction yes"},
		{"regex_static.txt", `^/(static|assets)/[a-zA-Z0-9._/-]+$`},
		{"regex_health.txt", `^/(health|ready|live)$`},
		{"crs_method.conf", `SecRule REQUEST_URI "@beginsWith /api/" "id:900103,phase:1,pass,log"`},
		{"suricata_ua.rules", `alert http any any -> any any (msg:"Known crawler"; flow:to_server; http.user_agent; content:"Googlebot"; sid:900203; rev:1;)`},
		{"nginx_gzip.conf", "gzip on;\ngzip_types text/css application/json;\ngzip_min_length 1024;"},
		{"redis_cluster.conf", "cluster-enabled no\ncluster-node-timeout 15000"},
		{"regex_locale.txt", `^/[a-z]{2}/(docs|guides|handbook)$`},
		{"crs_encoding.conf", `SecRule REQUEST_HEADERS:Accept-Encoding "@rx gzip" "id:900104,phase:1,pass,log"`},
	}
	idx = 0
	for _, seed := range ruleSeeds {
		idx++
		path := "/api/v1/admin/rules/validate"
		if idx%2 == 0 {
			path = "/api/v1/config/templates"
		}
		body := jsonBytes(map[string]any{"filename": seed.name, "content": seed.body, "enabled": true})
		meta := secvec.ObserveMeta{RecordID: uint64(703000 + idx), TimestampNs: baseTimestampNs + int64(idx)*int64(400_000_000), TenantSalt: salt, ClientAddr: ip4(198, 51, 100, 40+idx%8), StatusCode: 200, LatencyMs: 22}
		raw := rawPOST("admin.example.com", path, clientHeaders(2, 0x73, idx%5, true)+"Content-Type: application/json\r\n", body)
		if try(raw, meta) {
			g.ops.rules = append(g.ops.rules, seed.name+"\x00"+seed.body)
		}
	}
	if len(g.ops.rules) == 0 {
		g.ops.rules = append(g.ops.rules, "nginx.conf\x00worker_processes auto; events { worker_connections 1024; }")
	}
}
func (g *generator) buildCFBenign() {
	for i := 0; i < 14; i++ {
		r := g.startScenarioEx("CFOOD", "CF_benign_anon_steady", "synthetic:cf_benign", i, SplitCFOOD, i%2, 0)
		rec := SessionRecord{Label: 0, Family: 0}
		packets := 8 + i%7
		host := "web.acme-cloud.io"
		ts := 100.0
		for k := 0; k < packets; k++ {
			var raw []byte
			normal := g.normalPools[2]
			switch i % 3 {
			case 0:
				raw = rawGET("prom.acme-cloud.io", "/api/v1/query_range?query=up&step=15", cfMinimalHeaders(r.groupID, i+k))
			case 1:
				payload := pickSample(normal, i*71+k*13)
				raw = rawGET(host, "/api/v1/catalog/search?q="+url.QueryEscape(payload)+"&page=1", cfMinimalHeaders(r.groupID, i+k))
			default:
				raw = rawGET(host, fmt.Sprintf("/dashboard/analytics_%d?_rsc=%s", k%4, mixHex(uint64(k+i), 6)), cfMinimalHeaders(r.groupID, i+k))
			}
			status, lat := gateStatus(r.requestOnly, 200, 18.0)
			if !r.requestOnly && int(hashU(r.groupID*97+uint64(k))*100)%100 < 12 {
				status, lat = []int{404, 422}[(i+k)%2], 21.0
			}
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 10+i%40).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
			ts += 100.0
		}
		r.finish(rec, ViewMaskAll, false)
	}
	for i := 0; i < 8; i++ {
		r := g.startScenarioEx("CFOOD", "CF_benign_coffee_break", "synthetic:cf_benign", i, SplitCFOOD, boolToInt(i%3 == 0), 1)
		normal := g.normalPools[2]
		routes := []string{"/portal/articles", "/api/v1/catalog/search", "/shop/featured", "/docs/handbook", "/api/v1/orders"}
		before := 5 + i%4
		after := 4 + i%3
		rec := SessionRecord{Label: 0, Family: 0}
		ts := 120.0
		host := "portal.finops-edge.net"
		for k := 0; k < before+after; k++ {
			if k == before {
				ts += 360000
			}
			route := routes[(i+k)%len(routes)]
			payload := pickSample(normal, i*83+k*11)
			raw := benignPageRequest(host, route, payload, k, clientHeaders(2, r.groupID, 0, true))
			sB, lB := benignStatus(r.groupID, uint64(i*89+k))
			status, lat := gateStatus(r.requestOnly, sB, lB)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: ip4(203, 0, 113, 50+i%7).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
			ts += mixedDelayMs(r.groupID*1009 + uint64(k)*157)
		}
		r.finish(rec, ViewMaskAll, false)
	}
	for i := 0; i < 12; i++ {
		r := g.startScenarioEx("CFOOD", "CF_benign_corporate_nat", "synthetic:cf_benign", i, SplitCFOOD, boolToInt(i%4 == 0), 0)
		docs := g.docsPools[2]
		if len(docs) == 0 {
			docs = []string{"Quarterly operations review and deployment checklist for engineering teams."}
		}
		users := 18 + i%6
		prof, auth := benignProfileSelectors(i*13 + 3)
		if prof == 4 {
			prof = 2
		}
		auth = true
		rec := SessionRecord{Label: 0, Family: 0}
		sharedIP := ip4(198, 51, 100, 10+i%2).String()
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+49, 0, 0, func(u, k int, hdrs, payload string) []byte {
				return rawGET("portal.finops-edge.net", fmt.Sprintf("/api/v1/catalog/search?q=%s&page=1", url.QueryEscape(payload)), hdrs)
			})
		}
		ts := 70.0
		for u := 0; u < users; u++ {
			headers := clientHeaders(prof, r.groupID, u, auth)
			for k := 0; k < 2; k++ {
				var payload string
				var raw []byte
				if k == 0 {
					payload = pickSample(g.normalPools[2], i*131+u*17+k*7)
					raw = rawGET("portal.finops-edge.net", "/api/v1/catalog/search?q="+url.QueryEscape(payload)+"&page=1", headers)
				} else {
					payload = docs[(i*131+u*17+k*7)%len(docs)]
					raw = rawPOST("portal.finops-edge.net", "/api/v1/tickets/reply", headers+"Content-Type: application/json\r\n",
						jsonBytes(map[string]any{"ticket_id": 9000 + u, "comment": payload}))
				}
				sB, lB := benignStatus(r.groupID, uint64(i*107+u*17+k))
				status, lat := gateStatus(r.requestOnly, sB, lB)
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: sharedIP, StatusCode: status, LatencyMs: lat, RawRequest: string(raw)})
				ts += mixedDelayMs(r.groupID*1009 + uint64(u*2+k)*71)
			}
		}
		r.finish(rec, ViewMaskAll, false)
	}
	for i := 0; i < 8; i++ {
		r := g.startScenarioEx("CFOOD", "CF_benign_cms_docs", "synthetic:cf_benign", i, SplitCFOOD, 0, 0)
		docs := g.docsPools[2]
		reviewDocs := g.reviewDocsPools[2]
		var reviewGroup []benignReviewDoc
		useReview := i%2 == 1 && len(reviewDocs) > 0
		if useReview {
			pick := reviewDocs[(i/2)%len(reviewDocs)]
			if warmFor(i) && pick.Path == "/cms/articles/save" {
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
		authors := 4 + i%5
		requests := 24 + i%12
		rec := SessionRecord{Label: 0, Family: 0}
		if warmFor(i) {
			rec.WarmBackground = g.buildWarm(SplitCFOOD, r.groupID, r.groupID*7+51, 0, 0, func(u, k int, hdrs, payload string) []byte {
				body := jsonBytes(map[string]any{"article_id": 70000 + k, "title": "Operations guide", "content": payload})
				return rawPOST("cms.finops-edge.net", "/cms/articles/save", hdrs+"Content-Type: application/json\r\n", body)
			})
		}
		for k := 0; k < requests; k++ {
			u := k % authors
			var rawReq []byte
			if useReview {
				d := reviewGroup[(i*7+k*3+u)%len(reviewGroup)]
				rawReq = d.rawRequest(r.groupID, u, 70000+k)
			} else {
				content := cmsTechnicalDoc(i*97 + k)
				if len(docs) > 0 && (i+k)%3 == 0 {
					content = docs[(i*41+k*13)%len(docs)]
				}
				body := jsonBytes(map[string]any{"article_id": 70000 + k, "title": fmt.Sprintf("Operations guide %d", k), "content": content})
				headers := compactBenignCookieHeaders(r.groupID, u) + "Content-Type: application/json\r\n"
				host, path := "cms.finops-edge.net", "/cms/articles/save"
				if k%3 == 0 && len(g.ops.rules) > 0 {
					parts := strings.SplitN(g.ops.rules[(i+k)%len(g.ops.rules)], "\x00", 2)
					if len(parts) == 2 {
						host, path = "admin.finops-edge.net", "/api/v1/config/templates"
						body = jsonBytes(map[string]any{"filename": parts[0], "content": parts[1], "enabled": true})
					}
				}
				rawReq = rawPOST(host, path, headers, body)
			}
			status, lat := 200, 24.0
			if int(hashU(r.groupID*101+uint64(k))*100)%100 < 8 {
				status, lat = 422, 26
			}
			status, lat = gateStatus(r.requestOnly, status, lat)
			rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 80 + float64(k)*(200+float64(int(hashU(r.groupID+uint64(k)*11)*200))), ClientIP: ip4(203, 0, 113, 80+u%6).String(), StatusCode: status, LatencyMs: lat, RawRequest: string(rawReq)})
		}
		mask := ViewMaskAll
		if useReview {
			mask = ViewMaskRouteShape
		}
		r.finish(rec, mask, false)
	}
}

type xrayFeatureStat struct {
	Index    int     `json:"index"`
	Name     string  `json:"name"`
	Splits   int     `json:"splits"`
	Fraction float64 `json:"fraction,omitempty"`
}
