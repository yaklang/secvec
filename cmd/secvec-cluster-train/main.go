//go:build minirehs_regions

// Command secvec-cluster-train composes auditable multi-packet SessionRecord
// streams, extracts pure streaming 104d stateful feature rows, and provides
// SVHCLU01 X-ray plus frozen canary triage / snapshot regression gates.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/yaklang/secvec"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func composeAll(g *generator) {
	g.preparePools()
	g.buildCorpusSessions()
	g.buildN1()
	g.buildN2()
	g.buildTwins()
	g.buildP1BlindProbe()
	g.buildP1SequentialIDOR()
	g.buildP1CredentialStuffing()
	g.buildP1ReconScan()
	g.buildP1DistributedCampaign()
	g.buildP1AutomatedCadence()
	g.buildP1RareOutlierDiluted()
	g.buildP2Diluted()
	g.buildCFBenign()
	g.buildCFAttacks()
}
func writeComposed(outDir string, sessions []SessionRecord, groups []GroupMetaRecord) (string, string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	sessPath := filepath.Join(outDir, "state_sessions.jsonl")
	grpPath := filepath.Join(outDir, "groups.jsonl")
	sf, err := os.Create(sessPath)
	if err != nil {
		return "", "", err
	}
	sw := bufio.NewWriterSize(sf, 1<<20)
	for i := range sessions {
		b, err := json.Marshal(&sessions[i])
		if err != nil {
			sf.Close()
			return "", "", err
		}
		if _, err := sw.Write(append(b, '\n')); err != nil {
			sf.Close()
			return "", "", err
		}
	}
	if err := sw.Flush(); err != nil {
		sf.Close()
		return "", "", err
	}
	if err := sf.Close(); err != nil {
		return "", "", err
	}
	gf, err := os.Create(grpPath)
	if err != nil {
		return "", "", err
	}
	gw := bufio.NewWriterSize(gf, 1<<20)
	for i := range groups {
		b, err := json.Marshal(&groups[i])
		if err != nil {
			gf.Close()
			return "", "", err
		}
		if _, err := gw.Write(append(b, '\n')); err != nil {
			gf.Close()
			return "", "", err
		}
	}
	if err := gw.Flush(); err != nil {
		gf.Close()
		return "", "", err
	}
	if err := gf.Close(); err != nil {
		return "", "", err
	}
	return sessPath, grpPath, nil
}
func writeExtractOutputs(outDir string, sessionsPath string, clusters []byte, st *extractStats) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(outDir, "schema.json"), buildSchemaDoc()); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "clusters.bin"), clusters, 0o644); err != nil {
		return err
	}
	manifest := buildManifest(sessionsPath, clusters, st)
	if err := writeJSON(filepath.Join(outDir, "manifest.json"), manifest); err != nil {
		return err
	}
	return nil
}
func main() {
	mode := flag.String("mode", "all", "mode: all|compose|extract|xray|triage|canary")
	datasetsDir := flag.String("datasets", "./examples/datasets", "dataset directory")
	extraJSONL := flag.String("extra-jsonl", "", "comma-separated extra JSONL files")
	sessionJSONL := flag.String("session-jsonl", "", "comma-separated multi-packet session JSONL files")
	outDir := flag.String("out", "/tmp/secvec-cluster-data", "output directory")
	sessionsFile := flag.String("sessions-file", "", "SessionRecord JSONL file for extract/canary")
	modelPath := flag.String("model", "assets/state_cluster.svhf", "SVHCLU01 model path")
	compareModel := flag.String("compare-model", "", "optional comparison SVHCLU01 model")
	saveSnapshot := flag.String("save-snapshot", "", "write canary per-session snapshot JSON")
	diffBaseline := flag.String("diff-baseline", "", "compare canary snapshot against baseline JSON")
	failOnRegression := flag.Bool("fail-on-regression", false, "exit 3 on canary regressions")
	autoCache := flag.Bool("auto-cache", true, "load quarantined .cache/corpora files automatically")
	flag.Parse()
	switch *mode {
	case "xray":
		code, err := runXRay(*modelPath, *compareModel)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(code)
	case "canary", "triage":
		code, err := runCanary(canaryOptions{
			datasetsDir: *datasetsDir, modelPath: *modelPath, compareModelPath: *compareModel,
			saveSnapshot: *saveSnapshot, diffBaseline: *diffBaseline,
			failOnRegression: *failOnRegression, sessionsFile: *sessionsFile,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(code)
	case "all", "compose", "extract":
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", *mode)
		os.Exit(1)
	}
	sessPath := *sessionsFile
	grpPath := filepath.Join(*outDir, "groups.jsonl")
	if *mode == "compose" || *mode == "all" {
		c, err := loadCorpus(*datasetsDir, *extraJSONL, *sessionJSONL, *autoCache)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load corpus:", err)
			os.Exit(1)
		}
		g, err := newGenerator(c)
		if err != nil {
			fmt.Fprintln(os.Stderr, "init generator:", err)
			os.Exit(1)
		}
		composeAll(g)
		g.w.Close()
		sp, gp, err := writeComposed(*outDir, g.sessions, g.groups)
		if err != nil {
			fmt.Fprintln(os.Stderr, "write composed:", err)
			os.Exit(1)
		}
		sessPath, grpPath = sp, gp
		fmt.Printf("composed %d sessions in %s (groups=%d quarantined_skips=%d)\n", len(g.sessions), sp, len(g.groups), c.quarantinedSkips)
		if *mode == "compose" {
			return
		}
	}
	if *mode == "all" || *mode == "extract" {
		if sessPath == "" {
			sessPath = filepath.Join(*outDir, "state_sessions.jsonl")
		}
		if *sessionsFile != "" {
			cand := filepath.Join(filepath.Dir(*sessionsFile), "groups.jsonl")
			if _, err := os.Stat(cand); err == nil {
				grpPath = cand
			}
		}
		env, err := newObserveEnv()
		if err != nil {
			fmt.Fprintln(os.Stderr, "observe env:", err)
			os.Exit(1)
		}
		clusters, st, err := extractFromFile(sessPath, grpPath, env)
		env.close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "extract:", err)
			os.Exit(1)
		}
		if err := writeExtractOutputs(*outDir, sessPath, clusters, st); err != nil {
			fmt.Fprintln(os.Stderr, "write extract:", err)
			os.Exit(1)
		}
		fmt.Printf("extracted %d rows (%d bytes) from %d sessions in %s\n", st.totalRows, len(clusters), st.totalSessions, *outDir)
	}
	_ = secvec.DimStateModelVec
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
func benignPageRequest(host, route, payload string, seq int, headers string) []byte {
	switch route {
	case "/api/v1/documents/preview":
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/json\r\n"
		}
		return rawPOST(host, route, h, jsonBytes(map[string]any{"article_id": 20000 + seq, "title": fmt.Sprintf("Review %d", seq), "content": payload}))
	case "/api/v1/forms/submit":
		h := headers
		if !strings.Contains(strings.ToLower(h), "content-type:") {
			h += "Content-Type: application/x-www-form-urlencoded\r\n"
		}
		body := []byte("title=" + url.QueryEscape(fmt.Sprintf("Update %d", seq)) + "&body=" + url.QueryEscape(payload))
		return rawPOST(host, route, h, body)
	default:
		if strings.Contains(route, "search") {
			return rawGET(host, route+"?q="+url.QueryEscape(payload)+"&page=1", headers)
		}
		if route == "/api/v1/tickets" {
			return rawGET(host, route+"?assignee=user"+strconv.Itoa(seq%12)+"&page=1", headers)
		}
		return rawGET(host, route, headers)
	}
}
func runCanary(opts canaryOptions) (int, error) {
	data, err := os.ReadFile(opts.modelPath)
	if err != nil {
		return 1, err
	}
	model, err := secvec.DecodeStateClusterModel(data)
	if err != nil {
		return 1, err
	}
	suite := buildCanarySuite(opts.datasetsDir)
	if strings.TrimSpace(opts.sessionsFile) != "" {
		if err := appendSessionsFromFile(&suite, opts.sessionsFile); err != nil {
			return 1, err
		}
	}
	snap, scores := evaluateCanaryModel(model, opts.modelPath, suite)
	if opts.saveSnapshot != "" {
		if err := writeJSON(opts.saveSnapshot, snap); err != nil {
			return 1, err
		}
	}
	report := map[string]any{"mode": "canary", "model": opts.modelPath, "model_sha256": snap.ModelSHA256, "slices": snap.Slices, "scorecard": scores, "sessions": len(snap.Sessions), "snapshot": opts.saveSnapshot}
	if opts.compareModelPath != "" {
		cdata, err := os.ReadFile(opts.compareModelPath)
		if err != nil {
			return 1, err
		}
		cm, err := secvec.DecodeStateClusterModel(cdata)
		if err != nil {
			return 1, err
		}
		csnap, cscores := evaluateCanaryModel(cm, opts.compareModelPath, suite)
		xrNew, _ := xrayModel(opts.modelPath)
		xrOld, _ := xrayModel(opts.compareModelPath)
		var xd map[string]any
		if xrNew != nil && xrOld != nil {
			xd = xrayDiff(xrNew, xrOld)
		}
		report["compare"] = map[string]any{"model": opts.compareModelPath, "model_sha256": csnap.ModelSHA256, "scorecard": cscores, "diff_vs_primary": diffSnapshots(csnap, snap), "xray_diff": xd}
	}
	code := 0
	if opts.failOnRegression {
		for _, sc := range scores {
			if sc.FalsePositiveBlk > 0 {
				code = 3
			}
		}
	}
	if opts.diffBaseline != "" {
		braw, err := os.ReadFile(opts.diffBaseline)
		if err != nil {
			return 1, err
		}
		var base canarySnapshot
		if err := json.Unmarshal(braw, &base); err != nil {
			return 1, err
		}
		d := diffSnapshots(base, snap)
		report["baseline"] = opts.diffBaseline
		report["diff"] = d
		if opts.failOnRegression && (d.NewFP > 0 || d.LostHits > 0 || d.BenignBlocks > 0) {
			code = 3
		}
	}
	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(out))
	return code, nil
}
func appendSessionsFromFile(suite *[]canarySession, path string) error {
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
		var rec SessionRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return err
		}
		*suite = append(*suite, canarySession{Slice: "custom_sessions", Rec: rec})
	}
	return sc.Err()
}
func loadExternalSessions(c *corpus, path string) error {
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
		var raw struct {
			SessionGroup   string          `json:"session_group"`
			Source         string          `json:"source"`
			Label          int             `json:"label"`
			Family         int             `json:"family"`
			AllowedViews   []string        `json:"allowed_views"`
			ObservableMask uint8           `json:"observable_mask"`
			WarmBackground []SessionPacket `json:"warm_background"`
			Packets        []SessionPacket `json:"packets"`
		}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return fmt.Errorf("parse session %s: %w", path, err)
		}
		if raw.SessionGroup == "" || len(raw.Packets) == 0 {
			continue
		}
		bad := false
		for _, pkt := range raw.Packets {
			if isQuarantinedHoldout(c.holdout, pkt.rawReq()) || isQuarantinedHoldout(c.holdout, pkt.RawResponse) || hasTrainingForbidden(pkt.rawReq()) || hasTrainingForbidden(pkt.RawResponse) {
				bad = true
				break
			}
		}
		if bad {
			c.quarantinedSkips++
			continue
		}
		mask := raw.ObservableMask
		if mask == 0 {
			mask = viewMaskFromNames(raw.AllowedViews)
		}
		rec := SessionRecord{SessionGroup: raw.SessionGroup, Source: raw.Source, Label: raw.Label, Family: raw.Family, ObservableMask: mask, WarmBackground: raw.WarmBackground, Packets: raw.Packets}
		if rec.Source == "" {
			rec.Source = "external_session"
		}
		pool := c.pools[contentPool(rec.SessionGroup)]
		pool.sessions = append(pool.sessions, rec)
	}
	return sc.Err()
}
func (g *generator) preselectReconPaths(pool *corpusPool, split int) reconPool {
	ws := new(secvec.HTTPRegionWorkspace)
	defer ws.Close()
	salt := scenarioSalt(uint64(0x550000 + split))
	pureWords := []string{"tenants", "orders", "invoices", "audit", "metrics", "health", "config", "exports", "catalog", "reports", "jobs", "queues", "sessions", "tokens", "users", "roles", "alerts", "dashboards", "schemas", "versions"}
	purePrefixes := []string{"/api/internal/v2/", "/api/v1/internal/", "/internal/", "/admin/", "/actuator/", "/v1/debug/", "/v2/debug/", "/api/v2/", "/api/v3/", "/api/v1/", "/ops/", "/system/"}
	pureLatent := []string{"/api/internal/v2/tenants", "/admin/audit", "/actuator/metrics", "/swagger.json", "/graphql", "/v1/debug/config", "/internal/health", "/api/v2/export", "/api/v1/catalog", "/api/v2/items", "/api/v1/reports", "/api/v2/inventory", "/api/v1/status", "/api/v1/version", "/api/v1/config", "/internal/status", "/admin/users", "/admin/jobs", "/actuator/health", "/actuator/info", "/v2/health", "/v1/schema", "/api/v2/audit", "/api/v2/events", "/api/v1/metrics", "/api/v2/schedules", "/api/v1/projects", "/api/v2/accounts", "/internal/routes", "/system/info"}
	seen, pureCands := map[string]bool{}, []string{}
	addPure := func(p string) {
		if p != "" && !seen[p] && !strings.ContainsAny(p, " \r\n\"'<>") {
			seen[p] = true
			pureCands = append(pureCands, p)
		}
	}
	for _, p := range pureLatent {
		addPure(p)
	}
	for _, pre := range purePrefixes {
		for _, w := range pureWords {
			addPure(pre + w)
			addPure(pre + w + "/" + pureWords[(len(w)+3)%len(pureWords)])
		}
	}
	sensitiveCands := []string{}
	for _, p := range baseSensitivePaths() {
		sensitiveCands = append(sensitiveCands, p)
		for _, pre := range []string{"/api/v1", "/api/v2", "/v1", "/v2", "/portal", "/internal", "/public", "/static"} {
			sensitiveCands = append(sensitiveCands, pre+p)
			if strings.Contains(p, ".") {
				sensitiveCands = append(sensitiveCands, pre+strings.ReplaceAll(p, ".", "%2e"))
			}
		}
	}
	screen := func(path string, attempt int, requireZeroCue bool) bool {
		meta := secvec.ObserveMeta{RecordID: uint64(930000 + attempt), TimestampNs: baseTimestampNs + int64(attempt)*int64(200_000_000), TenantSalt: salt, ClientAddr: ip4(203, 0, 113, 30+attempt%15), StatusCode: 404, LatencyMs: 12}
		for _, host := range []string{"target.example.com", "edge.example.com"} {
			_, vec, ok := g.screenHTTP(rawGET(host, path, clientHeaders(4, uint64(attempt), attempt%5, false)), meta, ws)
			if !ok {
				return false
			}
			if requireZeroCue {
				for d := secvec.DimSVecCueSQLi; d <= secvec.DimSVecCueNoSQLPromptAuth; d++ {
					if vec[d] != 0 {
						return false
					}
				}
				if vec[secvec.DimSVecPrimaryRisk] > 0.05 {
					return false
				}
			}
		}
		return true
	}
	attempt, rp := 0, reconPool{}
	for _, p := range pureCands {
		if len(rp.pure) >= 72 || attempt > 2400 {
			break
		}
		if contentPool(p) != split || isQuarantinedHoldout(g.c.holdout, p) {
			continue
		}
		attempt++
		if screen(p, attempt, true) {
			rp.pure = append(rp.pure, p)
		}
	}
	for _, p := range sensitiveCands {
		if len(rp.sensitive) >= 72 || attempt > 4200 {
			break
		}
		if contentPool(p) != split || isQuarantinedHoldout(g.c.holdout, p) {
			continue
		}
		attempt++
		if screen(p, attempt, false) {
			rp.sensitive = append(rp.sensitive, p)
		}
	}
	if len(rp.pure) == 0 {
		for _, p := range pureLatent {
			if contentPool(p) == split {
				rp.pure = append(rp.pure, p)
			}
		}
	}
	if len(rp.sensitive) == 0 {
		for _, p := range baseSensitivePaths() {
			if contentPool(p) == split {
				rp.sensitive = append(rp.sensitive, p)
			}
		}
	}
	return rp
}
func (g *generator) buildCorpusSessions() {
	for s := 0; s < 3; s++ {
		for idx, rec := range g.c.pools[s].sessions {
			if len(rec.Packets) == 0 {
				continue
			}
			label := rec.Label
			if label != 0 {
				label = 1
			}
			fam := rec.Family
			if label == 0 {
				fam = 0
			} else if fam < 1 || fam > 7 {
				fam = 1
			}
			quadrant, template := "N1", "N1_external_session"
			switch {
			case strings.HasPrefix(rec.Source, "flow:"):
				if label == 0 {
					quadrant, template = "N1", "N1_http_flows"
				} else {
					quadrant, template = "N2", "N2_flow_sessions"
				}
			case strings.HasPrefix(rec.Source, "cache:raw_ua"):
				quadrant, template = "N1", "N1_ua_crawler_sessions"
			case strings.HasPrefix(rec.Source, "cache:raw_"):
				quadrant, template = "N1", "N1_crs_nuclei_sessions"
				if label == 1 {
					quadrant, template = "N2", "P1_crs_nuclei_sessions"
				}
			default:
				if label == 1 {
					quadrant, template = "N2", "External_attack_sessions"
				} else {
					quadrant, template = "N1", "External_benign_sessions"
				}
			}
			allZero := true
			for _, p := range rec.Packets {
				if p.StatusCode != 0 {
					allZero = false
					break
				}
			}
			r := g.startScenarioEx(quadrant, template, rec.Source, idx+s*10000, s, boolToInt(allZero), -1)
			rec.Label, rec.Family = label, fam
			if rec.ObservableMask == 0 {
				rec.ObservableMask = ViewMaskAll
			}
			r.finish(rec, rec.ObservableMask, false)
		}
	}
}
func (g *generator) preselectNormalPayloads(pool *corpusPool, split int) []textSample {
	ws := new(secvec.HTTPRegionWorkspace)
	defer ws.Close()
	salt := scenarioSalt(uint64(0x4e6f726d616c + split))
	seen, out := map[string]bool{}, make([]textSample, 0, 140)
	attempt := 0
	try := func(sm textSample) {
		if len(out) >= 140 || sm.Payload == "" || len(sm.Payload) > 512 || seen[sm.Payload] || contentPool(sm.Payload) != split {
			return
		}
		attempt++
		meta := secvec.ObserveMeta{RecordID: uint64(810000 + attempt), TimestampNs: baseTimestampNs + int64(attempt)*int64(200_000_000), TenantSalt: salt, ClientAddr: ip4(198, 51, 100, 20+attempt%20), StatusCode: 200, LatencyMs: 20}
		if res, _, err := g.pmodel.ObservePayloadResult([]byte(sm.Payload), secvec.PayloadResultOptions{}, meta); err != nil || res.Alert {
			return
		}
		if _, vec, ok := g.screenHTTP(rawGET("portal.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(sm.Payload)+"&page=1", clientHeaders(2, 0x88, attempt%9, true)), meta, ws); !ok || vec[secvec.DimSVecEvasionEncoding] >= 0.45 {
			return
		}
		postMeta := meta
		postMeta.RecordID++
		postMeta.TimestampNs += int64(200_000_000)
		body := jsonBytes(map[string]any{"article_id": 20000 + attempt, "title": "Operations review", "content": sm.Payload})
		if _, _, ok := g.screenHTTP(rawPOST("portal.example.com", "/api/v1/documents/preview", clientHeaders(2, 0x88, attempt%9, true)+"Content-Type: application/json\r\n", body), postMeta, ws); !ok {
			return
		}
		seen[sm.Payload] = true
		out = append(out, sm)
	}
	for _, list := range [][]textSample{pool.benignNormal, pool.oodBenign} {
		for _, sm := range list {
			if len(out) >= 140 || attempt > 1800 {
				break
			}
			try(sm)
		}
	}
	for n := 0; len(out) < 48 && n < 120; n++ {
		try(textSample{Payload: fmt.Sprintf("quarterly operations review notes for team %d covering service health and deployment planning", n)})
	}
	return out
}
