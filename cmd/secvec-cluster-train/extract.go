//go:build minirehs_regions

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/yaklang/secvec"
	"io"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

type observeEnv struct {
	d          *secvec.HTTPDetector
	cfg        secvec.HTTPMultiConfig
	w          *secvec.HTTPRegionWorkspace
	pm         *secvec.Model
	nextRecord uint64
}

func newObserveEnv() (*observeEnv, error) {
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
	return &observeEnv{d: d, cfg: cfg, w: new(secvec.HTTPRegionWorkspace), pm: pm}, nil
}
func (e *observeEnv) close() {
	if e != nil && e.w != nil {
		e.w.Close()
	}
}
func newExtractClusterers() (*secvec.StateClusterer, *secvec.StateClusterer) {
	cfg := secvec.DefaultStateClusterConfig()
	cfg.DisableDefaultModel = true
	cfg.TrackWakeWithoutModel = true
	cfg.DisableDecay = true
	cfg.HalfLife = 24 * time.Hour
	cfg.IdleExpire = 48 * time.Hour
	sc0 := secvec.NewStateClusterer(cfg)
	decay := cfg
	decay.DisableDecay = false
	decay.HalfLife = 2 * time.Minute
	decay.IdleExpire = 10 * time.Minute
	sc1 := secvec.NewStateClusterer(decay)
	return sc0, sc1
}
func requestHost(raw []byte) string {
	for _, line := range strings.Split(string(raw), "\r\n") {
		if len(line) > 5 && strings.EqualFold(line[:5], "Host:") {
			return strings.TrimSpace(line[5:])
		}
	}
	return "portal.example.com"
}
func tlsForPacket(pkt SessionPacket, groupID uint64) *secvec.TLSInfo {
	host := requestHost([]byte(pkt.rawReq()))
	switch pkt.TLSProfile {
	case 1:
		return &secvec.TLSInfo{Present: true, Version: 0x0303, CipherCount: 4, ExtensionCount: 4, ALPN: "http/1.1", SNI: host, SelfSignedOrBad: true}
	case 2:
		return &secvec.TLSInfo{Present: true, Version: 0x0304, CipherCount: 16, ExtensionCount: 12, HasGREASE: true, ALPN: "h2", SNI: host, HTTPDeclaredHost: host}
	}
	raw := pkt.rawReq()
	key := fmt.Sprintf("%d|%s", groupID, pkt.ClientIP)
	h := uint64(14695981039346656037)
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	u := hashU(h)
	browserUA := strings.Contains(raw, "Mozilla/5.0") && !strings.Contains(raw, "compatible;")
	if browserUA {
		if u < 0.80 {
			return &secvec.TLSInfo{Present: true, Version: 0x0304, CipherCount: 16, ExtensionCount: 12, HasGREASE: true, ALPN: "h2", SNI: host, HTTPDeclaredHost: host}
		}
		return nil
	}
	if u < 0.75 {
		return &secvec.TLSInfo{Present: true, Version: 0x0303, CipherCount: 5, ExtensionCount: 4, ALPN: "http/1.1", SNI: host}
	}
	return nil
}
func (e *observeEnv) observe(sc *secvec.StateClusterer, groupID uint64, pkt SessionPacket, tsNs int64) (secvec.StateLiveAssessment, bool) {
	recID := e.nextRecord
	e.nextRecord++
	addr := netip.Addr{}
	if pkt.ClientIP != "" {
		if a, err := netip.ParseAddr(pkt.ClientIP); err == nil {
			addr = a
		}
	}
	if !addr.IsValid() {
		addr = ip4(198, 51, 100, 10+int(groupID%200))
	}
	meta := secvec.ObserveMeta{RecordID: recID, TimestampNs: tsNs, TenantSalt: scenarioSalt(groupID), ClientAddr: addr, StatusCode: pkt.StatusCode, LatencyMs: pkt.LatencyMs, TLS: tlsForPacket(pkt, groupID)}
	var obs secvec.StateObservation
	if pkt.PayloadOnly {
		res, o, err := e.pm.ObservePayloadResult([]byte(pkt.rawReq()), secvec.PayloadResultOptions{}, meta)
		if err != nil || !res.Coverage.Complete {
			return secvec.StateLiveAssessment{}, false
		}
		obs = o
	} else {
		res, o, err := e.d.ObserveResultInto([]byte(pkt.rawReq()), e.cfg, nil, e.w, secvec.HTTPInputComplete, meta)
		if err != nil || !res.Coverage.Complete {
			return secvec.StateLiveAssessment{}, false
		}
		obs = o
	}
	return sc.ObserveLive(obs), true
}

type slotRef struct {
	view secvec.ClusterViewKind
	key  uint64
}

func refKey(refs secvec.StateClusterRefs, view secvec.ClusterViewKind) uint64 {
	switch view {
	case secvec.ClusterViewActor:
		return refs.ActorKey
	case secvec.ClusterViewRouteShape:
		return refs.RouteKey
	case secvec.ClusterViewCampaign:
		return refs.CampaignKey
	}
	return 0
}

type extractStats struct {
	totalRows          int
	totalSessions      int
	bySplit            [4]int
	byFamily           [8]int
	bySplitFamily      [4][8]int
	byQuadrantRows     map[string]int
	byTemplateRows     map[string]int
	byQuadrantSessions map[string]int
	byTemplateSessions map[string]int
	bySourceSessions   map[string]int
}

func newExtractStats() *extractStats {
	return &extractStats{
		byQuadrantRows: map[string]int{}, byTemplateRows: map[string]int{},
		byQuadrantSessions: map[string]int{}, byTemplateSessions: map[string]int{},
		bySourceSessions: map[string]int{},
	}
}
func (st *extractStats) noteSession(meta GroupMetaRecord) {
	if st == nil {
		return
	}
	st.totalSessions++
	st.byQuadrantSessions[meta.Quadrant]++
	st.byTemplateSessions[meta.TemplateGroup]++
	st.bySourceSessions[meta.SourceGroup]++
}
func (st *extractStats) noteRow(split int, family uint8, meta GroupMetaRecord) {
	if st == nil {
		return
	}
	st.totalRows++
	if split >= 0 && split < 4 {
		st.bySplit[split]++
		if family < 8 {
			st.bySplitFamily[split][family]++
		}
	}
	if family < 8 {
		st.byFamily[family]++
	}
	st.byQuadrantRows[meta.Quadrant]++
	st.byTemplateRows[meta.TemplateGroup]++
}
func extractOne(sc *secvec.StateClusterer, env *observeEnv, rec SessionRecord, meta GroupMetaRecord, dst []byte, st *extractStats) []byte {
	sc.Reset()
	warmBenign := make(map[slotRef]uint32)
	attackPkts := make(map[slotRef]uint32)
	sessionBenign := make(map[slotRef]uint32)
	lastAttackFam := make(map[slotRef]int)
	touched := make(map[slotRef]bool)
	lastEmit := make(map[slotRef]uint32)
	attackWakeOrd := make(map[slotRef]int)
	baseNs := baseTimestampNs + int64(meta.GroupID%10000)*int64(50_000_000)
	for _, pkt := range rec.WarmBackground {
		assess, ok := env.observe(sc, meta.GroupID, pkt, baseNs+int64(pkt.TsOffsetMs*1e6))
		if !ok {
			continue
		}
		for v := 0; v < 3; v++ {
			key := refKey(assess.Refs, secvec.ClusterViewKind(v))
			if key != 0 {
				warmBenign[slotRef{secvec.ClusterViewKind(v), key}]++
			}
		}
	}
	tryEmit := func(view secvec.ClusterViewKind, key uint64) {
		if key == 0 || rec.ObservableMask&(1<<uint8(view)) == 0 {
			return
		}
		ref := slotRef{view, key}
		if !touched[ref] {
			return
		}
		sum, ok := sc.InspectCluster(view, key)
		if !ok || sum.Count < 2 {
			return
		}
		label := uint8(0)
		family := uint8(0)
		early := false
		if rec.Label == 1 {
			if attackPkts[ref] == 0 {
				return
			}
			fam := rec.Family
			if fam == 0 {
				fam = lastAttackFam[ref]
			}
			if fam < 1 || fam > 7 {
				return
			}
			if fam == 5 && sum.UniqueActors < 3 {
				return
			}
			if view == secvec.ClusterViewRouteShape && (fam == 2 || fam == 3 || fam == 6) && warmBenign[ref] > 0 {
				return
			}
			if view == secvec.ClusterViewRouteShape && (warmBenign[ref] > 0 || fam == 5) && sum.MayResolveBenign {
				return
			}
			if fam == 3 && meta.RequestOnly && sum.AuthFailCount == 0 && (sum.Count < 4 || sum.MaxSessionsOnIP < 4) {
				return
			}
			if fam == 4 && meta.PureBehavioral && meta.RequestOnly && sum.UniqueRoutes < 7 {
				return
			}
			label = 1
			family = uint8(fam)
		}
		if prev, ok := lastEmit[ref]; ok && prev == sum.Count {
			return
		}
		if rec.Label == 1 {
			attackWakeOrd[ref]++
			if attackWakeOrd[ref] <= 3 || sum.Count <= 6 {
				early = true
			}
		}
		flags := uint8(0)
		if view == secvec.ClusterViewRouteShape && sum.MayResolveBenign {
			flags |= RowFlagMayResolveBenign
		}
		flags |= uint8(view&3) << RowFlagViewShift
		if meta.RequestOnly {
			flags |= RowFlagRequestOnly
		}
		if meta.WarmTable || len(rec.WarmBackground) > 0 {
			flags |= RowFlagWarmTable
		}
		if meta.PureBehavioral {
			flags |= RowFlagPureBehavioral
		}
		if early {
			flags |= RowFlagEarlyHorizon
		}
		vec := secvec.BuildStateModelVector(&sum.Features, view)
		dst = packStateRow(meta.Split, label, family, flags, sum.Count, meta.GroupID, &vec, dst)
		lastEmit[ref] = sum.Count
		st.noteRow(meta.Split, family, meta)
	}
	for _, pkt := range rec.Packets {
		assess, ok := env.observe(sc, meta.GroupID, pkt, baseNs+int64(pkt.TsOffsetMs*1e6))
		if !ok {
			continue
		}
		for v := 0; v < 3; v++ {
			view := secvec.ClusterViewKind(v)
			key := refKey(assess.Refs, view)
			if key == 0 {
				continue
			}
			ref := slotRef{view, key}
			touched[ref] = true
			if pkt.AttackFamily != 0 {
				attackPkts[ref]++
				lastAttackFam[ref] = pkt.AttackFamily
			} else {
				sessionBenign[ref]++
			}
		}
		for v := 0; v < 3; v++ {
			view := secvec.ClusterViewKind(v)
			if !assess.WokeView(view) {
				continue
			}
			tryEmit(view, refKey(assess.Refs, view))
		}
	}
	refs := make([]slotRef, 0, len(touched))
	for ref := range touched {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].view != refs[j].view {
			return refs[i].view < refs[j].view
		}
		return refs[i].key < refs[j].key
	})
	for _, ref := range refs {
		tryEmit(ref.view, ref.key)
	}
	_ = sessionBenign
	return dst
}
func loadGroupSidecar(path string) (map[string]GroupMetaRecord, []GroupMetaRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]GroupMetaRecord{}, nil, nil
		}
		return nil, nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	bySession := make(map[string]GroupMetaRecord)
	var list []GroupMetaRecord
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var meta GroupMetaRecord
		if err := json.Unmarshal([]byte(line), &meta); err != nil {
			return nil, nil, fmt.Errorf("parse groups %s: %w", path, err)
		}
		bySession[meta.SessionGroup] = meta
		list = append(list, meta)
	}
	return bySession, list, sc.Err()
}
func fallbackGroupMeta(seq uint64, rec SessionRecord) GroupMetaRecord {
	allZero := len(rec.Packets) > 0
	for _, p := range rec.Packets {
		if p.StatusCode != 0 {
			allZero = false
			break
		}
	}
	split := contentPool(rec.SessionGroup)
	return GroupMetaRecord{GroupID: seq, SessionGroup: rec.SessionGroup, SourceGroup: rec.Source, TemplateGroup: "external_session", Quadrant: "External", Split: split, Label: rec.Label, Family: rec.Family, RequestOnly: allZero, WarmTable: len(rec.WarmBackground) > 0}
}
func extractFromFile(sessionsPath, groupsPath string, env *observeEnv) ([]byte, *extractStats, error) {
	if env == nil {
		var err error
		env, err = newObserveEnv()
		if err != nil {
			return nil, nil, err
		}
		defer env.close()
	}
	bySession, _, err := loadGroupSidecar(groupsPath)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(sessionsPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 32*1024*1024)
	sc0, sc1 := newExtractClusterers()
	st := newExtractStats()
	var clusters []byte
	seq := uint64(0)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec SessionRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, nil, fmt.Errorf("parse sessions: %w", err)
		}
		meta, ok := bySession[rec.SessionGroup]
		if !ok {
			seq++
			meta = fallbackGroupMeta(seq, rec)
		}
		if meta.GroupID == 0 {
			seq++
			meta.GroupID = seq
		}
		st.noteSession(meta)
		sc := sc0
		if meta.EnableDecay {
			sc = sc1
		}
		clusters = extractOne(sc, env, rec, meta, clusters, st)
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return clusters, st, nil
}
func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type manifestDoc struct {
	TotalRows           int                       `json:"total_rows"`
	TotalSessions       int                       `json:"total_sessions"`
	RowBytes            int                       `json:"row_bytes"`
	Width               int                       `json:"width"`
	ActiveWidth         int                       `json:"active_width"`
	SessionsFile        string                    `json:"sessions_file"`
	SessionsSHA256      string                    `json:"sessions_sha256"`
	ClustersSHA256      string                    `json:"clusters_sha256"`
	ByQuadrant          map[string]int            `json:"by_quadrant"`
	BySplit             map[string]int            `json:"by_split"`
	ByFamily            map[string]int            `json:"by_family"`
	BySplitFamily       map[string]map[string]int `json:"by_split_family"`
	ScenariosByQuadrant map[string]int            `json:"scenarios_by_quadrant"`
	ByTemplate          map[string]int            `json:"by_template"`
	ByTemplateSessions  map[string]int            `json:"by_template_sessions"`
	BySourceSessions    map[string]int            `json:"by_source_sessions"`
	BySlice             map[string]int            `json:"by_slice"`
}

func buildManifest(sessionsPath string, clusters []byte, st *extractStats) manifestDoc {
	sessionsHash, _, _ := fileSHA256(sessionsPath)
	clusterHash := sha256.Sum256(clusters)
	m := manifestDoc{
		TotalRows: st.totalRows, TotalSessions: st.totalSessions,
		RowBytes: StateRowBytes, Width: secvec.DimStateModelVec, ActiveWidth: secvec.DimStateModelActive,
		SessionsFile: sessionsPath, SessionsSHA256: sessionsHash, ClustersSHA256: hex.EncodeToString(clusterHash[:]),
		ByQuadrant: st.byQuadrantRows, BySplit: map[string]int{}, ByFamily: map[string]int{},
		BySplitFamily: map[string]map[string]int{}, ScenariosByQuadrant: st.byQuadrantSessions,
		ByTemplate: st.byTemplateRows, ByTemplateSessions: st.byTemplateSessions,
		BySourceSessions: st.bySourceSessions, BySlice: map[string]int{},
	}
	for s := 0; s < 4; s++ {
		m.BySplit[fmt.Sprint(s)] = st.bySplit[s]
		m.BySplitFamily[fmt.Sprint(s)] = make(map[string]int)
		for f := 0; f < 8; f++ {
			m.BySplitFamily[fmt.Sprint(s)][fmt.Sprint(f)] = st.bySplitFamily[s][f]
		}
	}
	for f := 0; f < 8; f++ {
		m.ByFamily[fmt.Sprint(f)] = st.byFamily[f]
	}
	for k, v := range st.byTemplateRows {
		m.BySlice[k] = v
	}
	return m
}
func convertFlowSessions(pool *corpusPool) {
	if len(pool.flows) == 0 {
		return
	}
	groups := make(map[string][]datasetRow)
	for _, fl := range pool.flows {
		key := fl.RouteGroup
		if key == "" {
			key = fl.TfcClass + "|" + fl.ReqClass
		}
		if key == "|" {
			key = fl.ID
		}
		groups[key] = append(groups[key], fl)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for gi, key := range keys {
		rows := groups[key][:0]
		for _, fl := range groups[key] {
			if !hasTrainingForbidden(fl.effectiveRawReq()) && !hasTrainingForbidden(fl.effectiveRawResp()) {
				rows = append(rows, fl)
			}
		}
		if len(rows) == 0 {
			continue
		}
		label, fam := 0, 0
		for _, fl := range rows {
			if flowIsAttack(fl) {
				label, fam = 1, flowFamily(fl)
				break
			}
		}
		groupKey := key
		if contentPool(key) != contentPool(rows[0].effectiveRawReq()) && rows[0].RouteGroup == "" {
			groupKey = rows[0].effectiveRawReq()
		}
		for start, chunk := 0, 0; start < len(rows) && chunk < 3; start, chunk = start+10, chunk+1 {
			end := start + 10
			if end > len(rows) {
				end = len(rows)
			}
			rec := SessionRecord{SessionGroup: fmt.Sprintf("sg_flow_%x_%d", splitHash64(groupKey+fmt.Sprint(chunk))&0xffffff, gi), Source: "flow:" + firstNonEmpty(key, "flow"), Label: label, Family: fam, ObservableMask: ViewMaskAll}
			ts := float64(100 + (gi%17)*40)
			for _, fl := range rows[start:end] {
				rawReq := fl.effectiveRawReq()
				if rawReq == "" {
					continue
				}
				lat := fl.LatencyMs
				if lat <= 0 {
					lat = 20
				}
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: ts, ClientIP: fmt.Sprintf("198.51.100.%d", 20+gi%80), StatusCode: statusFromRawResp(fl.effectiveRawResp()), LatencyMs: lat, RawRequest: rawReq})
				ts += 180 + float64((gi+len(rec.Packets)*37)%320)
			}
			if len(rec.Packets) > 0 {
				pool.sessions = append(pool.sessions, rec)
			}
		}
	}
}
func convertUARows(rows []datasetRow, pools [3]*corpusPool) {
	buckets := [3][]datasetRow{}
	for _, r := range rows {
		if r.Payload == "" || forbiddenRowSplit(r.Split) || r.IsNeedle || hasTrainingForbidden(r.Payload) {
			continue
		}
		b := contentPool(r.Payload)
		buckets[b] = append(buckets[b], r)
	}
	paths := []string{"/robots.txt", "/sitemap.xml", "/articles/handbook", "/products/catalog", "/docs/guide", "/static/site.css"}
	for b := 0; b < 3; b++ {
		for start, si := 0, 0; start < len(buckets[b]) && si < 24; start, si = start+12, si+1 {
			end := start + 12
			if end > len(buckets[b]) {
				end = len(buckets[b])
			}
			rec := SessionRecord{SessionGroup: fmt.Sprintf("sg_ua_%d_%d", b, si), Source: "cache:raw_ua_recon_phase2", ObservableMask: ViewMaskAll}
			for j, r := range buckets[b][start:end] {
				hdr := "User-Agent: " + r.Payload + "\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.5\r\n\r\n"
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 120 + float64(j)*260, ClientIP: fmt.Sprintf("203.0.113.%d", 20+(si+j)%40), StatusCode: 200, LatencyMs: float64(16 + (si+j)%12), RawRequest: string(rawGET("shop.example.com", paths[(si+j)%len(paths)], hdr))})
			}
			pools[b].sessions = append(pools[b].sessions, rec)
		}
	}
}
func convertAttackRows(rows []datasetRow, source string, pools [3]*corpusPool) {
	recon := [3][]datasetRow{}
	probe := [3][]datasetRow{}
	for _, r := range rows {
		label := r.effectiveLabel()
		if !strings.HasPrefix(label, "Atk") || r.Payload == "" || forbiddenRowSplit(r.Split) || r.IsNeedle || hasTrainingForbidden(r.Payload) {
			continue
		}
		b := contentPool(r.Payload)
		if strings.HasPrefix(r.Payload, "/") && !strings.ContainsAny(r.Payload, " \r\n?=&\"'<>(){}$") {
			recon[b] = append(recon[b], r)
		} else {
			probe[b] = append(probe[b], r)
		}
	}
	src := strings.NewReplacer(":", "_", "/", "_").Replace(source)
	for b := 0; b < 3; b++ {
		for start, si := 0, 0; start < len(recon[b]) && si < 28; start, si = start+7, si+1 {
			end := start + 7
			if end > len(recon[b]) {
				end = len(recon[b])
			}
			rec := SessionRecord{SessionGroup: fmt.Sprintf("sg_%s_recon_%d_%d", src, b, si), Source: source, Label: 1, Family: 4, ObservableMask: ViewMaskActor}
			ip := fmt.Sprintf("198.51.100.%d", 30+si%60)
			prof, auth := attackProfileSelectors(si)
			user := si % 5
			for j, r := range recon[b][start:end] {
				hdr := clientHeaders(prof, uint64(si+1)*97+uint64(b), user, auth)
				raw := rawGET("nuclei-target.example.com", r.Payload, hdr)
				status := 404
				if j%3 == 2 {
					status = 403
				}
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 110 + float64(j)*230, ClientIP: ip, StatusCode: status, LatencyMs: float64(18 + (si+j)%12), RawRequest: string(raw), AttackFamily: 4})
			}
			pools[b].sessions = append(pools[b].sessions, rec)
		}
		for start, si := 0, 0; start < len(probe[b]) && si < 28; start, si = start+7, si+1 {
			end := start + 7
			if end > len(probe[b]) {
				end = len(probe[b])
			}
			rec := SessionRecord{SessionGroup: fmt.Sprintf("sg_%s_probe_%d_%d", src, b, si), Source: source, Label: 1, Family: 1, ObservableMask: ViewMaskActor | ViewMaskRouteShape}
			ip := fmt.Sprintf("198.51.100.%d", 90+si%60)
			prof, auth := attackProfileSelectors(si + 7)
			user := (si + 2) % 5
			for j, r := range probe[b][start:end] {
				hdr := clientHeaders(prof, uint64(si+1)*97+uint64(b), user, auth)
				raw := rawGET("validate.example.com", "/api/v1/validate?probe="+url.QueryEscape(r.Payload), hdr)
				rec.Packets = append(rec.Packets, SessionPacket{TsOffsetMs: 110 + float64(j)*230, ClientIP: ip, StatusCode: 200, LatencyMs: float64(18 + (si+j)%12), RawRequest: string(raw), AttackFamily: 1})
			}
			pools[b].sessions = append(pools[b].sessions, rec)
		}
	}
}
func (g *generator) preselectDocs(pool *corpusPool, split int) []string {
	ws := new(secvec.HTTPRegionWorkspace)
	defer ws.Close()
	salt := scenarioSalt(uint64(0x51a7c0de + split))
	seen, out := map[string]bool{}, make([]string, 0, 140)
	attempt := 0
	try := func(content string) {
		if content == "" || len(content) > 16384 || seen[content] || len(out) >= 140 || attempt > 2200 {
			return
		}
		attempt++
		body := jsonBytes(map[string]any{"article_id": 20000 + attempt, "title": "Operations guide", "content": content})
		meta := secvec.ObserveMeta{RecordID: uint64(900000 + attempt), TimestampNs: baseTimestampNs + int64(attempt)*int64(200_000_000), TenantSalt: salt, ClientAddr: ip4(198, 51, 100, 200+attempt%20), StatusCode: 200, LatencyMs: 24}
		res, obs, err := g.d.ObserveResultInto(rawPOST("cms.example.com", "/cms/articles/save", clientHeaders(2, 0x99, attempt%9, true)+"Content-Type: application/json\r\n", body), g.cfg, nil, ws, secvec.HTTPInputComplete, meta)
		if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly || obs.Envelope.Flags()&secvec.StateFlagMayResolveBenign == 0 {
			return
		}
		seen[content] = true
		out = append(out, content)
	}
	for _, sm := range pool.hardTech {
		if len(out) >= 140 || attempt > 1400 {
			break
		}
		if len(sm.Payload) >= 32 && contentPool(sm.Payload) == split {
			try(sm.Payload)
		}
	}
	for n := 0; len(out) < 96 && n < 120; n++ {
		content := cmsTechnicalDoc(split*1000 + n)
		if contentPool(content) != split {
			content = fmt.Sprintf("PostgreSQL indexing guide %d\n\nEngineers should benchmark the query plan, verify monitoring alerts, and record the deployment checklist for future maintenance.\n", split*1000+n)
		}
		try(content)
	}
	return out
}

type benignReviewDoc struct {
	Host    string
	Path    string
	Query   string
	Content string
	Cookie  string
	Profile int
	Auth    bool
}

func appendStateCookie(headers, cookie string) string {
	if cookie == "" {
		return headers
	}
	lines := strings.Split(headers, "\r\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.ToLower(line), "cookie:") {
			lines[i] = line + "; " + cookie
			return strings.Join(lines, "\r\n")
		}
	}
	return headers + "Cookie: " + cookie + "\r\n"
}

func (d benignReviewDoc) rawRequest(group uint64, user, articleID int) []byte {
	headers := clientHeaders(d.Profile, group, user, d.Auth)
	headers = appendStateCookie(headers, d.Cookie)
	headers += "Content-Type: application/json\r\n"
	path := d.Path
	if d.Query != "" {
		path += "?" + d.Query
	}
	body := jsonBytes(map[string]any{"article_id": articleID, "title": "Operations guide", "content": d.Content})
	return rawPOST(d.Host, path, headers, body)
}

func (g *generator) preselectBenignReviewDocs(pool *corpusPool, split int) []benignReviewDoc {
	ws := new(secvec.HTTPRegionWorkspace)
	defer ws.Close()
	salt := scenarioSalt(uint64(0x2be7c0de + split))
	routes := []struct{ host, path string }{
		{"cms.example.com", "/cms/articles/save"},
		{"wiki.example.com", "/wiki/pages/publish"},
		{"docs.example.com", "/api/v1/docs/revision"},
	}
	cookies := []string{"ui_hook=onfocus=autosave", "editor_cb=onchange=draft", "tab_state=onblur=sync", "panel_cb=onselect=compact"}
	queries := []string{"view_filter=union_team_notes", "draft_mode=update_table_index"}
	seen := map[string]bool{}
	out := make([]benignReviewDoc, 0, 36)
	attempt, screened := 0, 0
	try := func(content string, idx int) {
		if content == "" || len(content) > 16384 || len(out) >= 36 || attempt >= 1800 || screened >= 1200 {
			return
		}
		if contentPool(content) != split {
			return
		}
		r := routes[idx%len(routes)]
		cookie := cookies[(idx/len(routes))%len(cookies)]
		query := queries[(idx/(len(routes)*len(cookies)))%len(queries)]
		key := r.host + "|" + r.path + "|" + cookie + "|" + query + "|" + content
		if seen[key] {
			return
		}
		screened++
		doc := benignReviewDoc{Host: r.host, Path: r.path, Query: query, Content: content, Cookie: cookie, Profile: 2, Auth: true}
		for a := 0; a < 3; a++ {
			attempt++
			raw := doc.rawRequest(uint64(0x5100+idx*3+a), (idx+a)%9, 20000+attempt*3+a)
			if hasTrainingForbidden(string(raw)) {
				return
			}
			meta := secvec.ObserveMeta{RecordID: uint64(910000 + split*6000 + attempt*3 + a), TimestampNs: baseTimestampNs + int64(attempt*3+a)*int64(200_000_000), TenantSalt: salt, ClientAddr: ip4(198, 51, 100, 100+(attempt*3+a)%20), StatusCode: 200, LatencyMs: 24}
			res, obs, err := g.d.ObserveResultInto(raw, g.cfg, nil, ws, secvec.HTTPInputComplete, meta)
			if err != nil || res.Alert || !res.Coverage.Complete || res.ProtocolAnomaly {
				return
			}
			flags := obs.Envelope.Flags()
			if flags&secvec.StateFlagReview == 0 || flags&secvec.StateFlagMayResolveBenign == 0 {
				return
			}
		}
		seen[key] = true
		out = append(out, doc)
	}
	n := 0
	for i := 0; len(out) < 36 && attempt < 1800 && screened < 1200 && i < 600; i++ {
		try(cmsTechnicalDoc(split*1000+i), n)
		n++
	}
	for _, sm := range pool.hardTech {
		if len(out) >= 36 || attempt >= 1800 || screened >= 1200 {
			break
		}
		if len(sm.Payload) >= 180 {
			try(sm.Payload, n)
		}
		n++
	}
	return out
}
