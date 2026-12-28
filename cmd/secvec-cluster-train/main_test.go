//go:build minirehs_regions

package main

import (
	"encoding/binary"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type composedFixture struct {
	mu       sync.Mutex
	once     sync.Once
	sessions []SessionRecord
	groups   []GroupMetaRecord
	err      error
}

var sharedComposed composedFixture

func getComposed(t *testing.T) ([]SessionRecord, []GroupMetaRecord) {
	t.Helper()
	sharedComposed.once.Do(func() {
		dir := filepath.Join("..", "..", "examples", "datasets")
		c, err := loadCorpus(dir, "", "", true)
		if err != nil {
			sharedComposed.err = err
			return
		}
		g, err := newGenerator(c)
		if err != nil {
			sharedComposed.err = err
			return
		}
		composeAll(g)
		g.w.Close()
		sharedComposed.sessions = g.sessions
		sharedComposed.groups = g.groups
	})
	if sharedComposed.err != nil {
		t.Fatalf("compose fixture: %v", sharedComposed.err)
	}
	return sharedComposed.sessions, sharedComposed.groups
}

func writeJSONLFile(t *testing.T, dir, name string, lines []string) {
	t.Helper()
	path := filepath.Join(dir, name)
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestQuarantineRejectsHoldoutsAndPartitionsDisjointly(t *testing.T) {
	dir := t.TempDir()
	writeJSONLFile(t, dir, "wild_github_benchmark.jsonl", []string{
		`{"id":"h1","label":"AtkSQLi","split":"wild_holdout","payload":"HOLDOUT_MARKER_SECRET"}`,
		`{"id":"n1","label":"AtkXSS","split":"train","is_needle":true,"payload":"NEEDLE_MARKER_SECRET"}`,
		`{"id":"t1","label":"AtkSQLi","split":"train","payload":"attack-marker-alpha-unique"}`,
		`{"id":"b1","label":"BenignDoc","split":"train","payload":"benign-marker-beta-unique"}`,
	})
	writeJSONLFile(t, dir, "payloads_hackskills_patt.jsonl", []string{
		`{"id":"p1","label":"AtkXSS","split":"train","payload":"attack-marker-gamma-unique"}`,
		`{"id":"p2","label":"BenignDoc","split":"train","payload":"benign-marker-delta-unique"}`,
	})
	writeJSONLFile(t, dir, "external_ood_train.jsonl", []string{
		`{"id":"e1","label":"BenignDoc","split":"train","payload":"benign-marker-epsilon-unique"}`,
	})
	writeJSONLFile(t, dir, "crawler_identity_train.jsonl", []string{
		`{"id":"u1","label":"BenignCrawlerBot","split":"train","is_hard_negative":true,"payload":"BenignBot/1.0 zeta marker unique agent"}`,
	})
	writeJSONLFile(t, dir, "http_flows.jsonl", []string{
		`{"id":"f1","scenario":"normal","tfc_class":"TfcNormalUser","req_class":"ReqPageView","route_group":"rg-marker-eta-unique","raw_request":"GET /catalog HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n","raw_response":"HTTP/1.1 200 OK\r\n\r\nok","latency_ms":20}`,
	})
	// Reject the forbidden holdout basename immediately.
	holdout := filepath.Join(dir, "crawler_identity_holdout.jsonl")
	if err := os.WriteFile(holdout, []byte(`{"label":"BenignCrawlerBot","payload":"YandexPartner/3.0"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCorpus(dir, holdout, "", false); err == nil {
		t.Fatalf("expected crawler_identity_holdout.jsonl input path to be rejected")
	}
	if _, err := loadCorpus(dir, "", holdout, false); err == nil {
		t.Fatalf("expected crawler_identity_holdout.jsonl session path to be rejected")
	}

	c, err := loadCorpus(dir, "", "", false)
	if err != nil {
		t.Fatalf("loadCorpus: %v", err)
	}
	if c.quarantinedSkips < 2 {
		t.Fatalf("expected holdout/needle skips >= 2, got %d", c.quarantinedSkips)
	}
	// Markers must never leak from holdout/needle rows.
	all := strings.Builder{}
	for s := 0; s < 3; s++ {
		p := c.pools[s]
		for _, list := range [][]textSample{p.benignNormal, p.oodBenign, p.hardTech} {
			for _, sm := range list {
				if contentPool(sm.Payload) != s {
					t.Fatalf("sample in pool %d hashes to %d", s, contentPool(sm.Payload))
				}
				all.WriteString(sm.Payload)
			}
		}
		for _, list := range p.attackKinds {
			for _, v := range list {
				if contentPool(v) != s {
					t.Fatalf("attack sample in pool %d hashes to %d", s, contentPool(v))
				}
				all.WriteString(v)
			}
		}
		for _, ua := range p.crawlerUA {
			if contentPool(ua) != s {
				t.Fatalf("crawler UA in pool %d hashes to %d", s, contentPool(ua))
			}
		}
		for _, fl := range p.flows {
			key := fl.RouteGroup
			if key == "" {
				key = fl.effectiveRawReq()
			}
			if contentPool(key) != s {
				t.Fatalf("flow in pool %d hashes to %d", s, contentPool(key))
			}
		}
	}
	if strings.Contains(all.String(), "HOLDOUT_MARKER_SECRET") || strings.Contains(all.String(), "NEEDLE_MARKER_SECRET") {
		t.Fatalf("holdout or needle payload leaked into pools")
	}
	// The same content key deterministically maps to exactly one partition.
	alphaPool := contentPool("attack-marker-alpha-unique")
	for s := 0; s < 3; s++ {
		present := false
		for _, list := range c.pools[s].attackKinds {
			for _, v := range list {
				if v == "attack-marker-alpha-unique" {
					present = true
				}
			}
		}
		if present != (s == alphaPool) {
			t.Fatalf("alpha marker presence mismatch in pool %d (want %d)", s, alphaPool)
		}
	}
	// Deterministic SplitMix64 FNV-1a partition mapping 6/2/2.
	h := splitHash64("deterministic-partition-check")
	want := 2
	if h%10 < 6 {
		want = 0
	} else if h%10 < 8 {
		want = 1
	}
	if got := contentPool("deterministic-partition-check"); got != want {
		t.Fatalf("contentPool mapping mismatch for h%%10=%d got=%d want=%d", h%10, got, want)
	}
}

func TestComposedSessionsZeroParasitesAndZeroE2EClones(t *testing.T) {
	sessions, groups := getComposed(t)
	if len(sessions) == 0 || len(sessions) != len(groups) {
		t.Fatalf("unexpected composed sessions=%d groups=%d", len(sessions), len(groups))
	}
	forbidden := []string{
		"vu-server-health-scanner", "notebook''", "/api/v1/orgs/42/orders/90001",
		"claude-agent", "/render/preview?tpl={{7*7}}", "session=onload=done",
	}
	warmBenign, benignTotal, warmAtk, atkTotal := 0, 0, 0, 0
	for i := range sessions {
		s := &sessions[i]
		g := groups[i]
		if s.Label == 0 {
			benignTotal++
			if len(s.WarmBackground) > 0 {
				warmBenign++
			}
		} else {
			atkTotal++
			if len(s.WarmBackground) > 0 {
				warmAtk++
			}
		}
		for _, p := range append(append([]SessionPacket{}, s.WarmBackground...), s.Packets...) {
			raw := p.rawReq()
			for _, m := range forbidden {
				if strings.Contains(raw, m) {
					t.Fatalf("forbidden training literal %q in %s", m, s.SessionGroup)
				}
			}
			if s.Label == 1 {
				noQ := s.Family == 2 || s.Family == 3 || s.Family == 6 ||
					(s.Family == 4 && g.PureBehavioral)
				if noQ && (strings.Contains(raw, "?q=") || strings.Contains(raw, "&q=")) {
					t.Fatalf("forbidden ?q= probe in family %d session %s (template=%s)", s.Family, s.SessionGroup, g.TemplateGroup)
				}
			}
		}
	}
	if benignTotal == 0 || atkTotal == 0 {
		t.Fatalf("need both labels, got benign=%d attack=%d", benignTotal, atkTotal)
	}
	if float64(warmBenign)/float64(benignTotal) < 0.50 || float64(warmAtk)/float64(atkTotal) < 0.50 {
		t.Fatalf("warm-table coverage below 50%%: benign %d/%d attack %d/%d", warmBenign, benignTotal, warmAtk, atkTotal)
	}
}

func TestCorporateNATDiversePayloadsAndPacketLevelAttackOnset(t *testing.T) {
	sessions, groups := getComposed(t)
	natSessions := 0
	for i := range sessions {
		if groups[i].TemplateGroup != "N2_corporate_nat" {
			continue
		}
		natSessions++
		freq := map[string]int{}
		for _, p := range sessions[i].Packets {
			raw := p.rawReq()
			idx := strings.Index(raw, "\r\n\r\n")
			if !strings.Contains(raw, "POST /api/v1/tickets/reply") || idx < 0 {
				continue
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(raw[idx+4:]), &body); err != nil {
				t.Fatalf("corporate NAT JSON body: %v", err)
			}
			comment, _ := body["comment"].(string)
			if comment == "" {
				t.Fatalf("corporate NAT reply missing comment payload")
			}
			freq[comment]++
		}
		if len(freq) < 4 {
			t.Fatalf("corporate NAT session %s has too few distinct reply payloads: %d", sessions[i].SessionGroup, len(freq))
		}
		for payload, n := range freq {
			if n > 2 {
				t.Fatalf("corporate NAT payload repeated %d times: %.48q", n, payload)
			}
		}
	}
	if natSessions == 0 {
		t.Fatalf("no N2_corporate_nat sessions composed")
	}

	env, err := newObserveEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer env.close()
	sc0, _ := newExtractClusterers()
	headers := "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36\r\n" +
		"Accept: application/json\r\nCookie: connect.sid=s%3Aonset-test-session-1\r\n"
	benign := make([]SessionPacket, 0, 10)
	for k := 0; k < 10; k++ {
		payload := "quarterly operations review " + string(rune('a'+k))
		raw := rawGET("shop.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(payload)+"&page=1", headers)
		benign = append(benign, SessionPacket{
			TsOffsetMs: 50 + float64(k)*220, ClientIP: "203.0.113.55", StatusCode: 200,
			LatencyMs: 19, RawRequest: string(raw),
		})
	}
	attacks := make([]SessionPacket, 0, 3)
	for k := 0; k < 3; k++ {
		probe := "report' OR '1'='1' --"
		raw := rawGET("shop.example.com", "/api/v1/catalog/search?q="+url.QueryEscape(probe)+"&page=1", headers)
		attacks = append(attacks, SessionPacket{
			TsOffsetMs: 50 + float64(10+k)*220, ClientIP: "203.0.113.55", StatusCode: 200,
			LatencyMs: 19, RawRequest: string(raw), AttackFamily: 1,
		})
	}
	meta := GroupMetaRecord{GroupID: 1, SessionGroup: "onset", Split: 0, Label: 1, Family: 1}
	prefix := SessionRecord{SessionGroup: "onset", Label: 1, Family: 1, ObservableMask: ViewMaskActor | ViewMaskRouteShape, Packets: benign}
	prefixRows := extractOne(sc0, env, prefix, meta, nil, newExtractStats())
	if len(prefixRows) != 0 {
		t.Fatalf("pre-onset benign packets must not emit attack rows, got %d bytes", len(prefixRows))
	}
	full := SessionRecord{SessionGroup: "onset", Label: 1, Family: 1, ObservableMask: ViewMaskActor | ViewMaskRouteShape, Packets: append(append([]SessionPacket{}, benign...), attacks...)}
	rows := extractOne(sc0, env, full, meta, nil, newExtractStats())
	foundEarlyActor := false
	for off := 0; off+StateRowBytes <= len(rows); off += StateRowBytes {
		row := rows[off : off+StateRowBytes]
		label := row[1]
		family := row[2]
		flags := row[3]
		count := binary.LittleEndian.Uint32(row[4:8])
		if label == 1 {
			view := (flags & RowFlagViewMask) >> RowFlagViewShift
			if family != 1 {
				t.Fatalf("unexpected attack family %d", family)
			}
			if flags&RowFlagEarlyHorizon != 0 && view == uint8(secvecViewActor()) && count >= 11 {
				foundEarlyActor = true
			}
		}
	}
	if !foundEarlyActor {
		t.Fatalf("expected label=1 RowFlagEarlyHorizon actor row after packet 11 onset; rows=%d", len(rows)/StateRowBytes)
	}
}

func secvecViewActor() int { return 0 }

func TestXRayAndSchemaContract(t *testing.T) {
	schema := buildSchemaDoc()
	if schema.Width != 104 || schema.ActiveWidth != 99 || schema.RowBytes != 432 || schema.GoldenBytes != 440 {
		t.Fatalf("schema width/row contract mismatch: %+v", schema)
	}
	if schema.Splits["train"] != 0 || schema.Splits["cal"] != 1 || schema.Splits["val"] != 2 || schema.Splits["cf_ood"] != 3 {
		t.Fatalf("schema splits mismatch: %+v", schema.Splits)
	}
	for k, want := range map[string]int{
		"may_resolve_benign": 1, "view_shift": 1, "view_mask": 6, "request_only": 8,
		"warm_table": 16, "pure_behavioral": 32, "early_horizon": 64,
	} {
		if schema.RowFlags[k] != want {
			t.Fatalf("row flag %s=%d want %d", k, schema.RowFlags[k], want)
		}
	}
	if len(schema.BackgroundGuardDim) != 7 {
		t.Fatalf("expected 7 background guard dims, got %d", len(schema.BackgroundGuardDim))
	}
	for i, d := range schema.Dims {
		if d.Index != i {
			t.Fatalf("dim[%d] Index=%d", i, d.Index)
		}
	}
	if len(schema.Families) != 7 || schema.Families[0].Index != 1 || schema.Families[6].Index != 7 {
		t.Fatalf("families contract mismatch: %+v", schema.Families)
	}
	if _, err := json.Marshal(schema); err != nil {
		t.Fatalf("schema marshal: %v", err)
	}
	// Ensure the schema reflects a real writable file contract.
	tmp := filepath.Join(t.TempDir(), "schema.json")
	if err := writeJSON(tmp, schema); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"width"`, `"active_width"`, `"row_bytes"`, `"golden_bytes"`, `"splits"`, `"row_flags"`, `"views"`, `"feature_groups"`, `"background_guard_dims"`, `"dims"`, `"families"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("schema.json missing key %s", key)
		}
	}

	modelPath := filepath.Join("..", "..", "assets", "state_cluster.svhf")
	rep, err := xrayModel(modelPath)
	if err != nil {
		t.Fatalf("xrayModel: %v", err)
	}
	if !rep.Valid || len(rep.Forests) != 8 || len(rep.Branches) != 8 {
		t.Fatalf("unexpected xray report: valid=%v forests=%d", rep.Valid, len(rep.Forests))
	}
	main := rep.Forests["main"]
	if main == nil || main.NTrees == 0 || !main.Branchless || main.MaxNodes > 63 {
		t.Fatalf("unexpected main forest stats: %+v", main)
	}
	for _, g := range []string{"mean_whitebox", "jitter", "peak_cue", "spike_cue", "parent_dev", "relational", "timing", "state_view"} {
		if _, ok := main.FeatureGroups[g]; !ok {
			t.Fatalf("xray missing feature group %s", g)
		}
	}
	if len(main.BackgroundPct) != 7 {
		t.Fatalf("xray background dims=%d want 7", len(main.BackgroundPct))
	}
}
