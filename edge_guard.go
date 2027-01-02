package secvec

import (
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

const (
	edgeGuardNumShards = 64
	edgeGuardWays      = 4
	defaultEdgeSets    = 16 // 64 shards * 16 sets * 4 ways = 4096 IP slots (~320 KB fixed RAM)
)

// EdgeGuardConfig configures the sideband Edge WAF IP anomaly accumulator & anti-DDoS circuit breaker.
type EdgeGuardConfig struct {
	// TopN caps both streaming dense-attack segment evaluation and localized findings per request (default: 3).
	TopN int
	// Profile selects the document genre arbitration profile (default: SensitivityBalanced).
	Profile SensitivityProfile
	// WindowDuration is the per-IP risk accumulation window (default: 60s).
	WindowDuration time.Duration
	// QuarantineTTL is how long a flagged IP is short-circuited in O(1) (~100ns, 0 CGO calls) (default: 5m).
	QuarantineTTL time.Duration
	// ReportCooldown deduplicates upstream telemetry reports for the same IP (default: 3m).
	ReportCooldown time.Duration
	// FlagScoreThreshold is the cumulative window risk score required to quarantine & report an IP (default: 8.0).
	FlagScoreThreshold float32
	// ImmediateFlagOnDensityBomb immediately quarantines & reports any IP sending a HighDensityBomb payload (default: true).
	ImmediateFlagOnDensityBomb bool
	// MaxDeepBytesPerIPWindow caps full-payload deep scan bytes per IP per window before switching to 1KB head+tail micro-sampling (default: 256KB).
	MaxDeepBytesPerIPWindow int64
	// MaxTotalBytesPerIPWindow quarantines single-IP volumetric payload floods exceeding this byte volume in one window (default: 16MB).
	MaxTotalBytesPerIPWindow int64
	// TableCapacity sets the fixed-memory IP tracking slot count across 64 shards (default: 4096, zero unbounded map growth).
	TableCapacity int
	// IncludeFindingsOnReport attaches Top-N localized SegmentFindings when ShouldReport fires (default: true).
	IncludeFindingsOnReport bool
}

// DefaultEdgeGuardConfig returns production defaults tuned for sideband Edge WAF nodes.
func DefaultEdgeGuardConfig() EdgeGuardConfig {
	return EdgeGuardConfig{
		TopN:                       DefaultTopNFindings,
		Profile:                    SensitivityBalanced,
		WindowDuration:             60 * time.Second,
		QuarantineTTL:              5 * time.Minute,
		ReportCooldown:             3 * time.Minute,
		FlagScoreThreshold:         8.0,
		ImmediateFlagOnDensityBomb: true,
		MaxDeepBytesPerIPWindow:    256 * 1024,
		MaxTotalBytesPerIPWindow:   16 * 1024 * 1024,
		TableCapacity:              edgeGuardNumShards * defaultEdgeSets * edgeGuardWays,
		IncludeFindingsOnReport:    true,
	}
}

// EdgeDecision is the zero-allocation per-request verdict returned by EdgeGuard.InspectPayload.
type EdgeDecision struct {
	ClientIP         string           `json:"client_ip"`
	Flagged          bool             `json:"flagged"`
	FastShortCircuit bool             `json:"fast_short_circuit,omitempty"`
	BudgetThrottled  bool             `json:"budget_throttled,omitempty"`
	HighDensityBomb  bool             `json:"high_density_bomb,omitempty"`
	TopNTruncated    bool             `json:"top_n_truncated,omitempty"`
	ShouldReport     bool             `json:"should_report,omitempty"`
	Reason           string           `json:"reason,omitempty"`
	ReasonCN         string           `json:"reason_cn,omitempty"`
	WindowScore      float32          `json:"window_score,omitempty"`
	WindowAttackHits uint32           `json:"window_attack_hits,omitempty"`
	DistinctCWEs     uint8            `json:"distinct_cwes,omitempty"`
	ScannedBytes     int              `json:"scanned_bytes,omitempty"`
	OperatorDensity  float32          `json:"operator_density,omitempty"`
	Verdict          Prediction       `json:"verdict"`
	Findings         []SegmentFinding `json:"findings,omitempty"`
}

// EdgeIPReport is a compact upstream telemetry record emitted when EdgeDecision.ShouldReport is true.
type EdgeIPReport struct {
	TimestampUnix    int64            `json:"timestamp_unix"`
	ClientIP         string           `json:"client_ip"`
	Reason           string           `json:"reason"`
	ReasonCN         string           `json:"reason_cn"`
	WindowScore      float32          `json:"window_score"`
	WindowAttackHits uint32           `json:"window_attack_hits"`
	DistinctCWEs     uint8            `json:"distinct_cwes"`
	HighDensityBomb  bool             `json:"high_density_bomb"`
	TopNTruncated    bool             `json:"top_n_truncated"`
	OperatorDensity  float32          `json:"operator_density"`
	PrimaryCWE       string           `json:"primary_cwe,omitempty"`
	PrimaryAttackCN  string           `json:"primary_attack_cn,omitempty"`
	Confidence       float32          `json:"confidence,omitempty"`
	TriageTier       string           `json:"triage_tier,omitempty"`
	BriefCN          string           `json:"brief_cn,omitempty"`
	ATTACK           *ATTACKReport    `json:"attack_report,omitempty"`
	Findings         []SegmentFinding `json:"findings,omitempty"`
}

// BuildReport constructs a central-WAF telemetry payload (including lazy MITRE ATT&CK enrichment)
// for a flagged IP decision. Call this only when dec.ShouldReport is true.
func (d *EdgeDecision) BuildReport(now time.Time) EdgeIPReport {
	enriched := d.Verdict
	var att *ATTACKReport
	if enriched.IsAttack {
		att = enriched.EnrichATTACK()
	}
	return EdgeIPReport{
		TimestampUnix:    now.Unix(),
		ClientIP:         d.ClientIP,
		Reason:           d.Reason,
		ReasonCN:         d.ReasonCN,
		WindowScore:      d.WindowScore,
		WindowAttackHits: d.WindowAttackHits,
		DistinctCWEs:     d.DistinctCWEs,
		HighDensityBomb:  d.HighDensityBomb,
		TopNTruncated:    d.TopNTruncated,
		OperatorDensity:  d.OperatorDensity,
		PrimaryCWE:       enriched.CWE,
		PrimaryAttackCN:  enriched.CNName,
		Confidence:       enriched.Confidence,
		TriageTier:       enriched.TriageTier(),
		BriefCN:          enriched.BriefCN(),
		ATTACK:           att,
		Findings:         d.Findings,
	}
}

// EdgeGuardStats reports live anti-DDoS operational counters across all shards.
type EdgeGuardStats struct {
	TotalRequests      uint64
	ShortCircuitedReqs uint64
	BudgetThrottled    uint64
	DensityBombs       uint64
	QuarantinedEvents  uint64
	UpstreamReports    uint64
}

type edgeIPSlot struct {
	ipHash          uint64
	ip              string
	windowStartNs   int64
	quarantineEndNs int64
	lastReportNs    int64
	windowBytes     int64
	windowScore     float32
	attackHits      uint32
	cweMask         uint32
	lastReason      string
	lastReasonCN    string
	shortCircuitCN  string
}

type edgeShard struct {
	mu      sync.Mutex
	setMask uint32
	sets    [][edgeGuardWays]edgeIPSlot
}

// EdgeGuard is a lock-striped, fixed-memory sideband WAF anti-DDoS classifier & IP quarantine engine.
//
// It eliminates CPU-amplification DDoS attacks via four layers:
//  1. O(1) Sharded IP Quarantine Short-Circuit (~100ns/req, 0 allocs/op, 0 CGO calls on flagged IPs);
//  2. Per-IP Sliding-Window Byte Budget (auto-throttles clean 64KB floods to 1KB micro-samples);
//  3. Single-Pass Streaming + Top-N Bounded Payload Analysis (>=500-1200+ Mbps even on first-sight 64KB bombs);
//  4. Instant HighDensityBomb Quarantine + Multi-CWE Risk Accumulation with Cooldown-Deduplicated Reporting.
type EdgeGuard struct {
	cfg    EdgeGuardConfig
	model  *Model
	shards [edgeGuardNumShards]edgeShard

	totalReqs      atomic.Uint64
	shortCircuits  atomic.Uint64
	budgetThrottld atomic.Uint64
	densityBombs   atomic.Uint64
	quarantines    atomic.Uint64
	reports        atomic.Uint64
}

// NewEdgeGuard creates a sideband EdgeGuard using the embedded 128d DefaultPayloadModel.
func NewEdgeGuard(cfg EdgeGuardConfig) (*EdgeGuard, error) {
	m, err := DefaultPayloadModel()
	if err != nil {
		return nil, err
	}
	return NewEdgeGuardWithModel(m, cfg), nil
}

// NewEdgeGuardWithModel creates a sideband EdgeGuard bound to a caller-supplied payload *Model.
func NewEdgeGuardWithModel(m *Model, cfg EdgeGuardConfig) *EdgeGuard {
	def := DefaultEdgeGuardConfig()
	if cfg.TopN <= 0 {
		cfg.TopN = def.TopN
	}
	if cfg.WindowDuration <= 0 {
		cfg.WindowDuration = def.WindowDuration
	}
	if cfg.QuarantineTTL <= 0 {
		cfg.QuarantineTTL = def.QuarantineTTL
	}
	if cfg.ReportCooldown <= 0 {
		cfg.ReportCooldown = def.ReportCooldown
	}
	if cfg.FlagScoreThreshold <= 0 {
		cfg.FlagScoreThreshold = def.FlagScoreThreshold
	}
	if cfg.MaxDeepBytesPerIPWindow <= 0 {
		cfg.MaxDeepBytesPerIPWindow = def.MaxDeepBytesPerIPWindow
	}
	if cfg.MaxTotalBytesPerIPWindow <= 0 {
		cfg.MaxTotalBytesPerIPWindow = def.MaxTotalBytesPerIPWindow
	}
	if cfg.TableCapacity <= 0 {
		cfg.TableCapacity = def.TableCapacity
	}

	rawSets := cfg.TableCapacity / (edgeGuardNumShards * edgeGuardWays)
	if rawSets < 4 {
		rawSets = 4
	}
	setsPerShard := 1
	for setsPerShard < rawSets {
		setsPerShard <<= 1
	}

	eg := &EdgeGuard{
		cfg:   cfg,
		model: m,
	}
	for i := 0; i < edgeGuardNumShards; i++ {
		eg.shards[i].setMask = uint32(setsPerShard - 1)
		eg.shards[i].sets = make([][edgeGuardWays]edgeIPSlot, setsPerShard)
	}
	return eg
}

func hashClientIP(ip string) uint64 {
	const offset64 = 14695981039346656037
	const prime64 = 1099511628211
	var h uint64 = offset64
	for i := 0; i < len(ip); i++ {
		h ^= uint64(ip[i])
		h *= prime64
	}
	if h == 0 {
		h = 1
	}
	return h
}

// IsFlagged checks in O(1) whether clientIP is currently quarantined.
func (eg *EdgeGuard) IsFlagged(clientIP string) bool {
	return eg.IsFlaggedAt(clientIP, time.Now())
}

// IsFlaggedAt checks in O(1) whether clientIP is quarantined at timestamp now.
func (eg *EdgeGuard) IsFlaggedAt(clientIP string, now time.Time) bool {
	h := hashClientIP(clientIP)
	sh := &eg.shards[h&(edgeGuardNumShards-1)]
	nowNs := now.UnixNano()

	sh.mu.Lock()
	set := &sh.sets[uint32(h>>6)&sh.setMask]
	flagged := false
	for w := 0; w < edgeGuardWays; w++ {
		sl := &set[w]
		if sl.ipHash == h && sl.ip == clientIP {
			flagged = nowNs < sl.quarantineEndNs
			break
		}
	}
	sh.mu.Unlock()
	return flagged
}

// Stats returns a snapshot of live anti-DDoS operational counters.
func (eg *EdgeGuard) Stats() EdgeGuardStats {
	return EdgeGuardStats{
		TotalRequests:      eg.totalReqs.Load(),
		ShortCircuitedReqs: eg.shortCircuits.Load(),
		BudgetThrottled:    eg.budgetThrottld.Load(),
		DensityBombs:       eg.densityBombs.Load(),
		QuarantinedEvents:  eg.quarantines.Load(),
		UpstreamReports:    eg.reports.Load(),
	}
}

// InspectPayload evaluates payload from clientIP in streaming Top-N mode, short-circuiting
// quarantined DDoS IPs in ~100ns (0 allocs/op) and immediately quarantining high-density bombs.
func (eg *EdgeGuard) InspectPayload(clientIP string, payload []byte) EdgeDecision {
	return eg.InspectPayloadAt(clientIP, payload, time.Now())
}

// InspectPayloadAt is the deterministic timestamp variant of InspectPayload.
func (eg *EdgeGuard) InspectPayloadAt(clientIP string, payload []byte, now time.Time) EdgeDecision {
	eg.totalReqs.Add(1)
	nowNs := now.UnixNano()
	winNs := eg.cfg.WindowDuration.Nanoseconds()
	quarNs := eg.cfg.QuarantineTTL.Nanoseconds()
	coolNs := eg.cfg.ReportCooldown.Nanoseconds()

	h := hashClientIP(clientIP)
	sh := &eg.shards[h&(edgeGuardNumShards-1)]

	// ==================== Layer 1 & 2: O(1) Quarantine Short-Circuit & Byte-Budget Pre-Check ====================
	sh.mu.Lock()
	set := &sh.sets[uint32(h>>6)&sh.setMask]
	slotIdx := -1
	for w := 0; w < edgeGuardWays; w++ {
		if set[w].ipHash == h && set[w].ip == clientIP {
			slotIdx = w
			break
		}
	}

	var prevBytes int64
	if slotIdx >= 0 {
		sl := &set[slotIdx]
		if nowNs < sl.quarantineEndNs {
			shouldRep := false
			if sl.lastReportNs == 0 || nowNs-sl.lastReportNs >= coolNs {
				sl.lastReportNs = nowNs
				shouldRep = true
			}
			dec := EdgeDecision{
				ClientIP:         clientIP,
				Flagged:          true,
				FastShortCircuit: true,
				ShouldReport:     shouldRep,
				Reason:           "quarantined_short_circuit",
				ReasonCN:         sl.shortCircuitCN,
				WindowScore:      sl.windowScore,
				WindowAttackHits: sl.attackHits,
				DistinctCWEs:     uint8(bits.OnesCount32(sl.cweMask)),
			}
			sh.mu.Unlock()
			eg.shortCircuits.Add(1)
			if shouldRep {
				eg.reports.Add(1)
			}
			return dec
		}
		if nowNs-sl.windowStartNs >= winNs {
			sl.windowStartNs = nowNs
			sl.windowBytes = 0
			sl.windowScore = 0
			sl.attackHits = 0
			sl.cweMask = 0
		}
		prevBytes = sl.windowBytes
		sl.windowBytes += int64(len(payload))
		if eg.cfg.MaxTotalBytesPerIPWindow > 0 && sl.windowBytes > eg.cfg.MaxTotalBytesPerIPWindow {
			sl.quarantineEndNs = nowNs + quarNs
			sl.lastReason = "volumetric_payload_flood"
			sl.lastReasonCN = "单 IP 时间窗内请求体累计带宽超限，触发防 DDoS 流量熔断"
			sl.shortCircuitCN = "该 IP 处于高危/高密攻击隔离期内，旁路零开销熔断跳过 (" + sl.lastReasonCN + ")"
			shouldRep := sl.lastReportNs == 0 || nowNs-sl.lastReportNs >= coolNs
			if shouldRep {
				sl.lastReportNs = nowNs
			}
			dec := EdgeDecision{
				ClientIP:         clientIP,
				Flagged:          true,
				FastShortCircuit: true,
				BudgetThrottled:  true,
				ShouldReport:     shouldRep,
				Reason:           sl.lastReason,
				ReasonCN:         sl.lastReasonCN,
				WindowScore:      sl.windowScore,
				WindowAttackHits: sl.attackHits,
				DistinctCWEs:     uint8(bits.OnesCount32(sl.cweMask)),
			}
			sh.mu.Unlock()
			eg.shortCircuits.Add(1)
			eg.quarantines.Add(1)
			if shouldRep {
				eg.reports.Add(1)
			}
			return dec
		}
	}
	sh.mu.Unlock()

	// If single IP exceeded MaxDeepBytesPerIPWindow with clean traffic, micro-sample head 512B + tail 512B
	var microBuf [1025]byte
	scanBuf := payload
	budgetThrottled := false
	if eg.cfg.MaxDeepBytesPerIPWindow > 0 && prevBytes >= eg.cfg.MaxDeepBytesPerIPWindow && len(payload) > 1024 {
		copy(microBuf[:512], payload[:512])
		microBuf[512] = '\n'
		copy(microBuf[513:1025], payload[len(payload)-512:])
		scanBuf = microBuf[:]
		budgetThrottled = true
		eg.budgetThrottld.Add(1)
	}

	// ==================== Layer 3: Single-Pass Streaming + Top-N Bounded Analysis ====================
	docRep := documentOrUnknown(projectDocument(scanBuf, eg.cfg.Profile, documentRequest{
		limit: eg.cfg.TopN, findings: eg.cfg.IncludeFindingsOnReport, scanTruncationOnly: true,
	}))
	verdict := eg.model.PredictFast2x(docRep.AggregatedVec)

	if docRep.HighDensityBomb {
		eg.densityBombs.Add(1)
	}

	// Fast lock-free exit when completely benign and not a density bomb (and no existing entry needed unless tracking bytes)
	if !verdict.IsAttack && !docRep.HighDensityBomb {
		if slotIdx < 0 && len(payload) >= 4096 {
			// Record large-body byte budget for previously unseen IPs sending >=4KB payloads
			sh.mu.Lock()
			sl := acquireEdgeSlot(&sh.sets[uint32(h>>6)&sh.setMask], h, clientIP, nowNs, winNs)
			sl.windowBytes += int64(len(payload))
			sh.mu.Unlock()
		}
		return EdgeDecision{
			ClientIP:        clientIP,
			BudgetThrottled: budgetThrottled,
			TopNTruncated:   docRep.TopNTruncated,
			ScannedBytes:    docRep.ScannedBytes,
			OperatorDensity: docRep.OperatorDensity,
			Verdict:         verdict,
		}
	}

	// ==================== Layer 4: Bomb Quarantine & Sliding-Window Risk Accumulation ====================
	var (
		flagged      bool
		shouldReport bool
		reason       string
		reasonCN     string
		winScore     float32
		winHits      uint32
		distinctCWEs uint8
	)

	sh.mu.Lock()
	set = &sh.sets[uint32(h>>6)&sh.setMask]
	sl := acquireEdgeSlot(set, h, clientIP, nowNs, winNs)
	if slotIdx < 0 {
		sl.windowBytes += int64(len(payload))
	}

	if verdict.IsAttack {
		sl.attackHits++
		delta := triageTierRiskWeight(verdict.TriageTier())
		cweKey := verdict.CWE
		if cweKey == "" {
			cweKey = verdict.Label
		}
		cweBit := uint32(1) << (uint(hashClientIP(cweKey)) & 31)
		if sl.cweMask != 0 && (sl.cweMask&cweBit) == 0 {
			delta += 2.0 // Multi-vector scanner/fuzzer bonus across distinct attack families
		}
		sl.cweMask |= cweBit
		sl.windowScore += delta
	}

	if docRep.HighDensityBomb && eg.cfg.ImmediateFlagOnDensityBomb {
		flagged = true
		reason = "high_density_payload_bomb"
		reasonCN = "检测到高密度对抗/子链洪泛 Payload (疑似 WAF 算力放大或爆破探测)，单次命中立即隔离该 IP"
		if sl.windowScore < eg.cfg.FlagScoreThreshold {
			sl.windowScore = eg.cfg.FlagScoreThreshold
		}
	} else if sl.windowScore >= eg.cfg.FlagScoreThreshold {
		flagged = true
		reason = "cumulative_attack_threshold"
		reasonCN = "短时间窗内该 IP 高置信攻击命中分累计超阈值，判定为持续攻击源并隔离上报"
	}

	if flagged {
		wasQuarantined := nowNs < sl.quarantineEndNs
		sl.quarantineEndNs = nowNs + quarNs
		if sl.lastReason != reason || sl.shortCircuitCN == "" {
			sl.shortCircuitCN = "该 IP 处于高危/高密攻击隔离期内，旁路零开销熔断跳过 (" + reasonCN + ")"
		}
		sl.lastReason = reason
		sl.lastReasonCN = reasonCN
		if !wasQuarantined {
			eg.quarantines.Add(1)
		}
		if sl.lastReportNs == 0 || nowNs-sl.lastReportNs >= coolNs {
			sl.lastReportNs = nowNs
			shouldReport = true
		}
	}

	winScore = sl.windowScore
	winHits = sl.attackHits
	distinctCWEs = uint8(bits.OnesCount32(sl.cweMask))
	sh.mu.Unlock()

	var findings []SegmentFinding
	if shouldReport {
		eg.reports.Add(1)
		if eg.cfg.IncludeFindingsOnReport && verdict.IsAttack {
			findings = docRep.Findings
		}
	}

	return EdgeDecision{
		ClientIP:         clientIP,
		Flagged:          flagged,
		BudgetThrottled:  budgetThrottled,
		HighDensityBomb:  docRep.HighDensityBomb,
		TopNTruncated:    docRep.TopNTruncated,
		ShouldReport:     shouldReport,
		Reason:           reason,
		ReasonCN:         reasonCN,
		WindowScore:      winScore,
		WindowAttackHits: winHits,
		DistinctCWEs:     distinctCWEs,
		ScannedBytes:     docRep.ScannedBytes,
		OperatorDensity:  docRep.OperatorDensity,
		Verdict:          verdict,
		Findings:         findings,
	}
}

func acquireEdgeSlot(set *[edgeGuardWays]edgeIPSlot, h uint64, ip string, nowNs, winNs int64) *edgeIPSlot {
	for w := 0; w < edgeGuardWays; w++ {
		if set[w].ipHash == h && set[w].ip == ip {
			if nowNs >= set[w].quarantineEndNs && nowNs-set[w].windowStartNs >= winNs {
				set[w].windowStartNs = nowNs
				set[w].windowBytes = 0
				set[w].windowScore = 0
				set[w].attackHits = 0
				set[w].cweMask = 0
			}
			return &set[w]
		}
	}
	// 1. Prefer empty or expired unquarantined slot
	for w := 0; w < edgeGuardWays; w++ {
		if set[w].ipHash == 0 || (nowNs >= set[w].quarantineEndNs && nowNs-set[w].windowStartNs >= winNs) {
			set[w] = edgeIPSlot{ipHash: h, ip: ip, windowStartNs: nowNs}
			return &set[w]
		}
	}
	// 2. Prefer unquarantined slot with lowest windowScore (never evict active quarantined DDoS IPs for noise!)
	bestUnquar := -1
	var minScore float32
	for w := 0; w < edgeGuardWays; w++ {
		if nowNs >= set[w].quarantineEndNs {
			if bestUnquar < 0 || set[w].windowScore < minScore {
				bestUnquar = w
				minScore = set[w].windowScore
			}
		}
	}
	if bestUnquar >= 0 {
		set[bestUnquar] = edgeIPSlot{ipHash: h, ip: ip, windowStartNs: nowNs}
		return &set[bestUnquar]
	}
	// 3. All 4 ways actively quarantined: replace the one expiring soonest
	bestIdx := 0
	minEnd := set[0].quarantineEndNs
	for w := 1; w < edgeGuardWays; w++ {
		if set[w].quarantineEndNs < minEnd {
			bestIdx = w
			minEnd = set[w].quarantineEndNs
		}
	}
	set[bestIdx] = edgeIPSlot{ipHash: h, ip: ip, windowStartNs: nowNs}
	return &set[bestIdx]
}

func triageTierRiskWeight(tier string) float32 {
	switch tier {
	case TierCritical:
		return 5.0
	case TierHigh:
		return 3.0
	case TierReview:
		return 1.2
	default:
		return 0.3
	}
}
