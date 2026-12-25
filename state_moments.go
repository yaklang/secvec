// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"math/bits"
)

// ==================== Streaming Fixed-Size Sketches & Vector Moments ====================

// cardinalitySketch64 is a zero-allocation fixed-memory cardinality estimator.
// A 64-bit linear-counting bitmap gives exact-ish estimates for small
// cardinalities (1..48) while a 16-register HyperLogLog array scales to
// 100,000+ without dynamic memory.
type cardinalitySketch64 struct {
	bits uint64
	regs [16]uint8
}

// Add inserts one 64-bit token hash in O(1) pure bit operations.
func (s *cardinalitySketch64) Add(h uint64) {
	if s == nil {
		return
	}
	s.bits |= 1 << (h & 63)
	hm := svecMix64(h)
	idx := (hm >> 60) & 15
	w := hm << 4
	rank := uint8(bits.LeadingZeros64(w)) + 1
	if rank > 63 {
		rank = 63
	}
	if rank > s.regs[idx] {
		s.regs[idx] = rank
	}
}

// Merge folds another sketch into s as an exact deduplicated union. Shared
// tokens present in both sketches are counted once.
func (s *cardinalitySketch64) Merge(other *cardinalitySketch64) {
	if s == nil || other == nil {
		return
	}
	s.bits |= other.bits
	for i := range s.regs {
		if other.regs[i] > s.regs[i] {
			s.regs[i] = other.regs[i]
		}
	}
}

// Count returns the estimated number of distinct inserted tokens in O(1).
func (s *cardinalitySketch64) Count() uint32 {
	if s == nil {
		return 0
	}
	z := uint(bits.OnesCount64(s.bits))
	if z == 0 {
		return 0
	}
	if z <= 7 {
		return uint32(z)
	}
	if z <= 52 {
		est := -64.0 * math.Log(1.0-float64(z)/64.0)
		if est <= 0 {
			return 0
		}
		return uint32(math.Round(est))
	}
	var sum float64
	zeros := 0
	for _, r := range s.regs {
		if r == 0 {
			zeros++
			continue
		}
		if r <= 63 {
			sum += 1.0 / float64(uint64(1)<<r)
		} else {
			sum += math.Exp2(-float64(r))
		}
	}
	if sum == 0 {
		return 0
	}
	est := 0.673 * 16.0 * 16.0 / sum
	if est <= 40.0 && zeros > 0 {
		est = 16.0 * math.Log(16.0/float64(zeros))
	}
	if est <= 0 || math.IsNaN(est) {
		return 0
	}
	return uint32(math.Round(est))
}

// welfordTiming tracks ordered positive inter-arrival intervals in milliseconds.
type welfordTiming struct {
	count      uint32
	aiBandHits uint32
	mean       float64
	m2         float64
	lastNs     int64
	hasLast    bool
}

// Add consumes one observation timestamp in nanoseconds.
func (t *welfordTiming) Add(tsNs int64) {
	if t == nil {
		return
	}
	if t.hasLast && tsNs > t.lastNs {
		dtMs := float64(tsNs-t.lastNs) / 1e6
		if dtMs > 0 {
			t.count++
			delta := dtMs - t.mean
			t.mean += delta / float64(t.count)
			delta2 := dtMs - t.mean
			t.m2 += delta * delta2
			if dtMs >= 750 && dtMs <= 7500 {
				t.aiBandHits++
			}
		}
	}
	t.lastNs = tsNs
	t.hasLast = true
}

// Merge combines two streaming timing accumulators with Chan's exact parallel
// Welford variance formula in O(1).
func (t *welfordTiming) Merge(other *welfordTiming) {
	if t == nil || other == nil {
		return
	}
	if other.lastNs > t.lastNs || !t.hasLast {
		t.lastNs = other.lastNs
	}
	if other.hasLast {
		t.hasLast = true
	}
	if other.count > 0 {
		nA, nB := float64(t.count), float64(other.count)
		total := nA + nB
		delta := other.mean - t.mean
		t.mean += delta * nB / total
		t.m2 += other.m2 + delta*delta*(nA*nB/total)
		t.count += other.count
	}
	t.aiBandHits += other.aiBandHits
}

func (t *welfordTiming) MeanMs() float32 {
	if t == nil || t.count == 0 {
		return 0
	}
	return float32(t.mean)
}

func (t *welfordTiming) CV() float32 {
	if t == nil || t.count < 2 || t.mean <= 0 {
		return 0
	}
	variance := t.m2 / float64(t.count)
	if variance < 0 {
		variance = 0
	}
	return float32(math.Sqrt(variance) / t.mean)
}

func (t *welfordTiming) Regularity() float32 {
	if t == nil || t.count < 3 || t.mean < 20 {
		return 0
	}
	return svecClamp01(1 - clusterIATCVFactor*float64(t.CV()))
}

func (t *welfordTiming) JitterBeacon() float32 {
	if t == nil || t.count < 4 || t.mean < 400 {
		return 0
	}
	cv := float64(t.CV())
	return svecClamp01(1 - 3.5*math.Abs(cv-0.10))
}

func (t *welfordTiming) AICadenceRatio() float32 {
	if t == nil || t.count == 0 {
		return 0
	}
	return svecClamp01(float64(t.aiBandHits) / float64(t.count))
}

// svecMoments maintains streaming (mean, M2, max) for all 64 dimensions.
type svecMoments struct {
	count uint32
	mean  [DimSVec]float32
	m2    [DimSVec]float32
	peak  [DimSVec]float32
}

func (m *svecMoments) Update(v *SVec) {
	if m == nil || v == nil {
		return
	}
	if m.count == 0 {
		m.count = 1
		m.mean = *v
		m.peak = *v
		m.m2 = [DimSVec]float32{}
		return
	}
	m.count++
	n := float32(m.count)
	for d := 0; d < DimSVec; d++ {
		x := v[d]
		delta := x - m.mean[d]
		mean := m.mean[d] + delta/n
		m.mean[d] = mean
		m.m2[d] += delta * (x - mean)
		if x > m.peak[d] {
			m.peak[d] = x
		}
	}
}

// UpdateAndDeviation folds v into the running moments and returns the squared
// Euclidean deviation of v from the updated mean vector.
func (m *svecMoments) UpdateAndDeviation(v *SVec) float32 {
	if m == nil || v == nil {
		return 0
	}
	if m.count == 0 {
		m.count = 1
		m.mean = *v
		m.peak = *v
		m.m2 = [DimSVec]float32{}
		return 0
	}
	m.count++
	n := float32(m.count)
	var dev float32
	for d := 0; d < DimSVec; d++ {
		x := v[d]
		delta := x - m.mean[d]
		mean := m.mean[d] + delta/n
		m.mean[d] = mean
		m.m2[d] += delta * (x - mean)
		if x > m.peak[d] {
			m.peak[d] = x
		}
		diff := x - mean
		dev += diff * diff
	}
	return dev
}

// Merge combines two streaming 64d vector moment accumulators using exact
// 64-wide parallel Welford merges.
func (m *svecMoments) Merge(other *svecMoments) {
	if m == nil || other == nil || other.count == 0 {
		return
	}
	if m == other {
		cp := *other
		other = &cp
	}
	if m.count == 0 {
		*m = *other
		return
	}
	nA, nB := float64(m.count), float64(other.count)
	total := nA + nB
	for d := 0; d < DimSVec; d++ {
		delta := float64(other.mean[d]) - float64(m.mean[d])
		m.mean[d] = float32(float64(m.mean[d]) + delta*(nB/total))
		m.m2[d] = float32(float64(m.m2[d]) + float64(other.m2[d]) + delta*delta*(nA*nB/total))
		if other.peak[d] > m.peak[d] {
			m.peak[d] = other.peak[d]
		}
	}
	m.count += other.count
}

func (m *svecMoments) MeanRaw() SVec {
	if m == nil {
		return SVec{}
	}
	return m.mean
}

func (m *svecMoments) CentroidSVec() SVec {
	if m == nil {
		return SVec{}
	}
	out := SVec(m.mean)
	NormalizeSVecInto(&out, &out)
	return out
}

func (m *svecMoments) StdSVec() SVec {
	var out SVec
	if m == nil || m.count < 2 {
		return out
	}
	n := float32(m.count)
	for d := 0; d < DimSVec; d++ {
		v := m.m2[d] / n
		if v > 0 {
			out[d] = float32(math.Sqrt(float64(v)))
		}
	}
	return out
}

func (m *svecMoments) PeakSVec() SVec {
	if m == nil {
		return SVec{}
	}
	return m.peak
}

// svecSubspaceDeviation returns 1 - cosine over one subspace, handling zero
// vectors symmetrically (both zero => 0 deviation; one zero => 1 deviation).
func svecSubspaceDeviation(a, b *SVec, start, length int) float32 {
	if a == nil || b == nil || length <= 0 || start < 0 || start >= DimSVec {
		return 0
	}
	end := start + length
	if end > DimSVec {
		end = DimSVec
	}
	var dot, na, nb float64
	for i := start; i < end; i++ {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na <= 1e-12 && nb <= 1e-12 {
		return 0
	}
	if na <= 1e-12 || nb <= 1e-12 {
		return 1
	}
	cos := dot / math.Sqrt(na*nb)
	return svecClamp01(1 - cos)
}

// SVecSubspaceCosine computes cosine similarity over one SVec subspace.
func SVecSubspaceCosine(a, b *SVec, start, length int) float32 {
	if a == nil || b == nil || length <= 0 || start < 0 || start >= DimSVec {
		return 0
	}
	end := start + length
	if end > DimSVec {
		end = DimSVec
	}
	var dot, na, nb float64
	for i := start; i < end; i++ {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na <= 0 || nb <= 0 {
		return 0
	}
	cos := dot / math.Sqrt(na*nb)
	if cos > 1 {
		cos = 1
	} else if cos < -1 {
		cos = -1
	}
	return float32(cos)
}

// svecZeroSafeCosine is cosine similarity over one SVec subspace where two
// all-zero subspaces are defined as perfectly similar (1.0) and exactly one
// all-zero subspace is defined as orthogonal (0.0).
func svecZeroSafeCosine(a, b *SVec, start, length int) float32 {
	if a == nil || b == nil || length <= 0 || start < 0 || start >= DimSVec {
		return 0
	}
	end := start + length
	if end > DimSVec {
		end = DimSVec
	}
	var dot, na, nb float64
	for i := start; i < end; i++ {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na <= 1e-12 && nb <= 1e-12 {
		return 1
	}
	if na <= 1e-12 || nb <= 1e-12 {
		return 0
	}
	cos := dot / math.Sqrt(na*nb)
	if cos > 1 {
		cos = 1
	} else if cos < -1 {
		cos = -1
	}
	return float32(cos)
}

// ==================== 96d Cluster Feature Vector ====================

const ClusterFeatureDim = 96
const DimClusterVec = ClusterFeatureDim

// Shared scaling constants used by both forward 96d feature projection
// (svecBuildClusterVec) and SessionInfo reconstruction (ToSessionInfo).
const (
	clusterIATScaleMs              = 60000.0
	clusterIATCVFactor             = 2.5
	clusterVolumeLogScale          = 1024.0
	clusterActorLogScale           = 512.0
	clusterSharedIPSessionLogScale = 128.0
	clusterEncodingBitScale        = 8.0
)

// 96d ClusterVec named dimensions grouped by semantic band.
const (
	// [0..43] Mean white-box coordinates in exact clusterWhiteBoxDims order.
	DimClusterMeanAuthPresence = iota // 0
	DimClusterMeanBrowserNegotiation
	DimClusterMeanAutomationTool
	DimClusterMeanProxyHopAnomaly
	DimClusterMeanHeaderCountLog
	DimClusterMeanCookieDensity
	DimClusterMeanTLSStackCoherence
	DimClusterMeanSessionEntropy
	DimClusterMeanActionMutability // 8
	DimClusterMeanResourceGranularity
	DimClusterMeanDynSlotNumeric
	DimClusterMeanDynSlotOpaque
	DimClusterMeanContainerComplexity
	DimClusterMeanParamCountLog
	DimClusterMeanBizAuthSensitive
	DimClusterMeanBizContentIO
	DimClusterMeanFocusScalarPurity // 16
	DimClusterMeanFocusProseNat
	DimClusterMeanFocusLenLog
	DimClusterMeanFocusEntropy
	DimClusterMeanFocusEntropyJump
	DimClusterMeanFocusSymbolDensity
	DimClusterMeanFocusQuoteImbalance
	DimClusterMeanFocusBracketDepth
	DimClusterMeanDecodeDepth
	DimClusterMeanEvasionEncoding
	DimClusterMeanFramingHPPAnom
	DimClusterMeanFocusLocRole
	DimClusterMeanCueSQLi // 28
	DimClusterMeanCueXSS
	DimClusterMeanCueCMDi
	DimClusterMeanCuePathLFI
	DimClusterMeanCueSSRFRedir
	DimClusterMeanCueSSTIJNDI
	DimClusterMeanCueDeserXXE
	DimClusterMeanCueNoSQLPromptAuth
	DimClusterMeanGenreProse
	DimClusterMeanGenreCodeJS
	DimClusterMeanGenreMarkupHTML
	DimClusterMeanGenreCleanStructCfg
	DimClusterMeanCtxResolvedConf
	DimClusterMeanPrimaryRisk
	DimClusterMeanRespErrorAuth
	DimClusterMeanRespLeakAmpRTT // 43
)

const (
	// [44..56] Behavioral standard deviation / jitter coordinates.
	DimClusterStdFocusScalarPurity = iota + 44 // 44
	DimClusterStdFocusProseNat
	DimClusterStdFocusLenLog
	DimClusterStdFocusEntropy
	DimClusterStdFocusSymbolDensity
	DimClusterStdFocusQuoteImbalance
	DimClusterStdFocusBracketDepth
	DimClusterStdEvasionEncoding
	DimClusterStdParamCountLog
	DimClusterStdPrimaryRisk
	DimClusterStdRespErrorAuth
	DimClusterStdRespLeakAmpRTT
	DimClusterStdMaxAttackCue // 56
)

const (
	// [57..59] Signed-sketch spherical dispersion.
	DimClusterDispClientSketch = iota + 57 // 57
	DimClusterDispEndpointSketch
	DimClusterDispFocusSketch // 59
)

const (
	// [60..67] Peak sub-threshold attack cues.
	DimClusterPeakCueSQLi = iota + 60 // 60
	DimClusterPeakCueXSS
	DimClusterPeakCueCMDi
	DimClusterPeakCuePathLFI
	DimClusterPeakCueSSRFRedir
	DimClusterPeakCueSSTIJNDI
	DimClusterPeakCueDeserXXE
	DimClusterPeakCueNoSQLPromptAuth // 67
)

const (
	// [68..75] Peak-minus-mean anti-dilution spike.
	DimClusterSpikeCueSQLi = iota + 68 // 68
	DimClusterSpikeCueXSS
	DimClusterSpikeCueCMDi
	DimClusterSpikeCuePathLFI
	DimClusterSpikeCueSSRFRedir
	DimClusterSpikeCueSSTIJNDI
	DimClusterSpikeCueDeserXXE
	DimClusterSpikeCueNoSQLPromptAuth // 75
)

const (
	// [76..79] Parent-route baseline subspace deviation.
	DimClusterParentDevS1 = iota + 76 // 76
	DimClusterParentDevS2
	DimClusterParentDevS3
	DimClusterParentDevS4 // 79
)

const (
	// [80..95] Relational, cardinality, monotonicity, outcome & Welford timing.
	DimClusterParentReqShare = iota + 80 // 80
	DimClusterParentActorShare
	DimClusterVolumeLog
	DimClusterRouteDiversity
	DimClusterTargetDiversity
	DimClusterFocusValDiversity
	DimClusterActorSpreadLog
	DimClusterSharedIPSessionLog
	DimClusterIntIDMonotonicity
	DimClusterAlertRatio
	DimClusterReviewRatio
	DimClusterAllMayResolveBenign
	DimClusterEncodingDiversity
	DimClusterIATMeanLog
	DimClusterIATRegularity
	DimClusterTimingBeaconAICadence // 95
)

type ClusterMonotonicConstraint = int8

const (
	ClusterMonotonicNeg  ClusterMonotonicConstraint = -1
	ClusterMonotonicNone ClusterMonotonicConstraint = 0
	ClusterMonotonicPos  ClusterMonotonicConstraint = 1
)

// ClusterDimSpec is the self-describing metadata schema for one 96d
// ClusterVec coordinate.
type ClusterDimSpec struct {
	Index       int
	Name        string
	CNName      string
	Group       string
	Kind        Interpretability
	Monotonic   int8 // -1 = benign/suppressing, 0 = unconstrained/context, +1 = risk-increasing (for Phase 2 HistGBDT monotonic_cst)
	Description string
}

// AllClusterDimSpecs returns the self-describing metadata for all 96
// ClusterVec dimensions in index order.
func AllClusterDimSpecs() [DimClusterVec]ClusterDimSpec {
	var specs [DimClusterVec]ClusterDimSpec
	add := func(idx int, name, cn, group string, kind Interpretability, mono ClusterMonotonicConstraint, desc string) {
		specs[idx] = ClusterDimSpec{
			Index: idx, Name: name, CNName: cn, Group: group, Kind: kind,
			Monotonic: int8(mono), Description: desc,
		}
	}

	// [0..43] mean white-box coordinates.
	add(DimClusterMeanAuthPresence, "cluster_mean_auth_presence", "鉴权存在度均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicNone, "观察窗口内鉴权/会话凭据存在度的均值")
	add(DimClusterMeanBrowserNegotiation, "cluster_mean_browser_negotiation", "浏览器协商完备度均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicNeg, "浏览器头协商完备度均值，良性浏览器请求偏高")
	add(DimClusterMeanAutomationTool, "cluster_mean_automation_tool", "自动化工具度均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicPos, "扫描器/CLI/Agent 自动化工具特征均值")
	add(DimClusterMeanProxyHopAnomaly, "cluster_mean_proxy_hop_anomaly", "代理链异常度均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicPos, "代理跳数异常与转发头伪造冲突均值")
	add(DimClusterMeanHeaderCountLog, "cluster_mean_header_count_log", "请求头数量对数均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicNone, "归一化请求头数量对数的均值")
	add(DimClusterMeanCookieDensity, "cluster_mean_cookie_density", "Cookie密度均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicNone, "请求 Cookie 数量归一化密度均值")
	add(DimClusterMeanTLSStackCoherence, "cluster_mean_tls_stack_coherence", "TLS栈一致性均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicNeg, "浏览器 UA 与 TLS/HTTP2 栈一致性均值")
	add(DimClusterMeanSessionEntropy, "cluster_mean_session_entropy", "会话凭据质量均值", "c_mean_s1", InterpWhiteBox, ClusterMonotonicNone, "会话/鉴权凭据值熵与 token 质量均值")

	add(DimClusterMeanActionMutability, "cluster_mean_action_mutability", "动作变更度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "HTTP 方法写操作变更度均值")
	add(DimClusterMeanResourceGranularity, "cluster_mean_resource_granularity", "资源粒度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "接口资源对象粒度均值")
	add(DimClusterMeanDynSlotNumeric, "cluster_mean_dyn_slot_numeric", "动态整数槽强度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "路径/参数动态整数槽强度均值")
	add(DimClusterMeanDynSlotOpaque, "cluster_mean_dyn_slot_opaque", "动态不透明槽强度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "UUID/哈希动态不透明槽强度均值")
	add(DimClusterMeanContainerComplexity, "cluster_mean_container_complexity", "容器复杂度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "请求容器嵌套复杂度均值")
	add(DimClusterMeanParamCountLog, "cluster_mean_param_count_log", "参数数量对数均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "归一化参数数量对数均值")
	add(DimClusterMeanBizAuthSensitive, "cluster_mean_biz_auth_sensitive", "业务鉴权敏感度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "业务鉴权/登录/凭据接口敏感度均值")
	add(DimClusterMeanBizContentIO, "cluster_mean_biz_content_io", "业务内容IO度均值", "c_mean_s2", InterpWhiteBox, ClusterMonotonicNone, "富文本/上传/Webhook/RPC 工作负载均值")

	add(DimClusterMeanFocusScalarPurity, "cluster_mean_focus_scalar_purity", "焦点标量纯度均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicNone, "焦点字段标量/标识符纯度均值")
	add(DimClusterMeanFocusProseNat, "cluster_mean_focus_prose_nat", "焦点自然文本度均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicNeg, "焦点字段自然语言文本度均值")
	add(DimClusterMeanFocusLenLog, "cluster_mean_focus_len_log", "焦点长度对数均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicNone, "焦点字段归一化长度对数均值")
	add(DimClusterMeanFocusEntropy, "cluster_mean_focus_entropy", "焦点信息熵均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicNone, "焦点字段归一化 Shannon 熵均值")
	add(DimClusterMeanFocusEntropyJump, "cluster_mean_focus_entropy_jump", "焦点熵跳变均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "焦点字段局部滑窗熵跳变均值")
	add(DimClusterMeanFocusSymbolDensity, "cluster_mean_focus_symbol_density", "焦点符号密度均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "焦点字段特殊符号密度均值")
	add(DimClusterMeanFocusQuoteImbalance, "cluster_mean_focus_quote_imbalance", "焦点引号失衡均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "焦点字段引号密度与失衡均值")
	add(DimClusterMeanFocusBracketDepth, "cluster_mean_focus_bracket_depth", "焦点括号嵌套均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "焦点字段括号最大嵌套深度均值")
	add(DimClusterMeanDecodeDepth, "cluster_mean_decode_depth", "嵌套解码深度均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "嵌套 URL/Unicode/HTML 解码深度均值")
	add(DimClusterMeanEvasionEncoding, "cluster_mean_evasion_encoding", "编码逃逸综合度均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "多编码逃逸绕过综合度均值")
	add(DimClusterMeanFramingHPPAnom, "cluster_mean_framing_hpp_anom", "HPP与组帧异常均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicPos, "参数污染与协议组帧异常均值")
	add(DimClusterMeanFocusLocRole, "cluster_mean_focus_loc_role", "焦点位置角色均值", "c_mean_s3", InterpWhiteBox, ClusterMonotonicNone, "焦点字段所在位置角色均值")

	add(DimClusterMeanCueSQLi, "cluster_mean_cue_sqli", "亚阈值SQLi火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "SQLi 亚阈值原语火苗均值")
	add(DimClusterMeanCueXSS, "cluster_mean_cue_xss", "亚阈值XSS火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "XSS 亚阈值原语火苗均值")
	add(DimClusterMeanCueCMDi, "cluster_mean_cue_cmdi", "亚阈值CMDi火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "CMDi/代码执行亚阈值火苗均值")
	add(DimClusterMeanCuePathLFI, "cluster_mean_cue_path_lfi", "亚阈值Path/LFI火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "路径穿越/LFI 亚阈值火苗均值")
	add(DimClusterMeanCueSSRFRedir, "cluster_mean_cue_ssrf_redir", "亚阈值SSRF/跳转火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "SSRF/开放跳转亚阈值火苗均值")
	add(DimClusterMeanCueSSTIJNDI, "cluster_mean_cue_ssti_jndi", "亚阈值SSTI/JNDI火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "SSTI/JNDI 亚阈值火苗均值")
	add(DimClusterMeanCueDeserXXE, "cluster_mean_cue_deser_xxe", "亚阈值反序列化/XXE火苗均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "反序列化/XXE 亚阈值火苗均值")
	add(DimClusterMeanCueNoSQLPromptAuth, "cluster_mean_cue_nosql_prompt_auth", "亚阈值NoSQL/提示注入/鉴权篡改均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "NoSQL/提示注入/鉴权篡改火苗均值")
	add(DimClusterMeanGenreProse, "cluster_mean_genre_prose", "散文体裁抑制均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicNeg, "自然语言散文体裁良性抑制均值")
	add(DimClusterMeanGenreCodeJS, "cluster_mean_genre_code_js", "代码/JS体裁抑制均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicNeg, "源码/压缩 JS 体裁抑制均值")
	add(DimClusterMeanGenreMarkupHTML, "cluster_mean_genre_markup_html", "HTML富文本体裁抑制均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicNeg, "CMS 富文本 HTML 体裁抑制均值")
	add(DimClusterMeanGenreCleanStructCfg, "cluster_mean_genre_clean_struct_cfg", "干净结构/配置体裁抑制均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicNeg, "干净 JSON/URI/配置体裁抑制均值")
	add(DimClusterMeanCtxResolvedConf, "cluster_mean_ctx_resolved_conf", "语境消歧置信均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicNeg, "良性语境/已消解置信均值")
	add(DimClusterMeanPrimaryRisk, "cluster_mean_primary_risk", "首轮主风险分均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "首轮检测器主风险分均值")
	add(DimClusterMeanRespErrorAuth, "cluster_mean_resp_error_auth", "响应错误/鉴权反馈均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "响应错误与鉴权失败反馈均值")
	add(DimClusterMeanRespLeakAmpRTT, "cluster_mean_resp_leak_amp_rtt", "响应泄露/放大/延迟均值", "c_mean_s4", InterpWhiteBox, ClusterMonotonicPos, "响应泄露/放大/高延迟综合均值")

	// [44..56] behavioral std / jitter coordinates.
	add(DimClusterStdFocusScalarPurity, "cluster_std_focus_scalar_purity", "焦点标量纯度标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicNone, "焦点标量纯度在窗口内的波动标准差")
	add(DimClusterStdFocusProseNat, "cluster_std_focus_prose_nat", "焦点自然文本度标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicNone, "焦点自然文本度波动标准差")
	add(DimClusterStdFocusLenLog, "cluster_std_focus_len_log", "焦点长度对数标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicNone, "焦点字段长度对数波动标准差")
	add(DimClusterStdFocusEntropy, "cluster_std_focus_entropy", "焦点信息熵标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicNone, "焦点信息熵波动标准差")
	add(DimClusterStdFocusSymbolDensity, "cluster_std_focus_symbol_density", "焦点符号密度标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "焦点特殊符号密度波动标准差")
	add(DimClusterStdFocusQuoteImbalance, "cluster_std_focus_quote_imbalance", "焦点引号失衡标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "引号失衡震荡标准差，盲注注入高")
	add(DimClusterStdFocusBracketDepth, "cluster_std_focus_bracket_depth", "焦点括号嵌套标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "括号嵌套波动标准差")
	add(DimClusterStdEvasionEncoding, "cluster_std_evasion_encoding", "编码逃逸综合度标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "编码逃逸方式波动标准差")
	add(DimClusterStdParamCountLog, "cluster_std_param_count_log", "参数数量对数标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicNone, "参数数量对数波动标准差")
	add(DimClusterStdPrimaryRisk, "cluster_std_primary_risk", "首轮主风险分标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "首轮主风险分波动标准差")
	add(DimClusterStdRespErrorAuth, "cluster_std_resp_error_auth", "响应错误/鉴权反馈标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "响应错误反馈波动标准差")
	add(DimClusterStdRespLeakAmpRTT, "cluster_std_resp_leak_amp_rtt", "响应泄露/放大/延迟标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "响应泄露/延迟波动标准差")
	add(DimClusterStdMaxAttackCue, "cluster_std_max_attack_cue", "亚阈值攻击火苗最大标准差", "c_jitter", InterpWhiteBox, ClusterMonotonicPos, "8 类亚阈值攻击火苗标准差的最大值")

	// [57..59] signed-sketch spherical dispersion.
	add(DimClusterDispClientSketch, "cluster_disp_client_sketch", "客户端软栈草图色散", "c_sketch_disp", InterpOpaque, ClusterMonotonicNone, "客户端软栈 8d 带符号草图标准差 RMS 色散")
	add(DimClusterDispEndpointSketch, "cluster_disp_endpoint_sketch", "接口Schema草图色散", "c_sketch_disp", InterpOpaque, ClusterMonotonicNone, "接口 Schema 8d 带符号草图标准差 RMS 色散")
	add(DimClusterDispFocusSketch, "cluster_disp_focus_sketch", "焦点节奏草图色散", "c_sketch_disp", InterpOpaque, ClusterMonotonicNone, "焦点节奏 4d 带符号草图标准差 RMS 色散")

	// [60..67] peak attack cues.
	add(DimClusterPeakCueSQLi, "cluster_peak_cue_sqli", "峰值SQLi火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "SQLi 亚阈值火苗峰值")
	add(DimClusterPeakCueXSS, "cluster_peak_cue_xss", "峰值XSS火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "XSS 亚阈值火苗峰值")
	add(DimClusterPeakCueCMDi, "cluster_peak_cue_cmdi", "峰值CMDi火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "CMDi/代码执行亚阈值火苗峰值")
	add(DimClusterPeakCuePathLFI, "cluster_peak_cue_path_lfi", "峰值Path/LFI火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "路径穿越/LFI 亚阈值火苗峰值")
	add(DimClusterPeakCueSSRFRedir, "cluster_peak_cue_ssrf_redir", "峰值SSRF/跳转火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "SSRF/开放跳转亚阈值火苗峰值")
	add(DimClusterPeakCueSSTIJNDI, "cluster_peak_cue_ssti_jndi", "峰值SSTI/JNDI火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "SSTI/JNDI 亚阈值火苗峰值")
	add(DimClusterPeakCueDeserXXE, "cluster_peak_cue_deser_xxe", "峰值反序列化/XXE火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "反序列化/XXE 亚阈值火苗峰值")
	add(DimClusterPeakCueNoSQLPromptAuth, "cluster_peak_cue_nosql_prompt_auth", "峰值NoSQL/提示注入/鉴权篡改火苗", "c_peak_cue", InterpWhiteBox, ClusterMonotonicPos, "NoSQL/提示注入/鉴权篡改火苗峰值")

	// [68..75] peak-minus-mean anti-dilution spike.
	add(DimClusterSpikeCueSQLi, "cluster_spike_cue_sqli", "SQLi火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "SQLi 火苗峰值相对均值尖峰，防稀释")
	add(DimClusterSpikeCueXSS, "cluster_spike_cue_xss", "XSS火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "XSS 火苗峰值相对均值尖峰")
	add(DimClusterSpikeCueCMDi, "cluster_spike_cue_cmdi", "CMDi火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "CMDi 火苗峰值相对均值尖峰")
	add(DimClusterSpikeCuePathLFI, "cluster_spike_cue_path_lfi", "Path/LFI火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "Path/LFI 火苗峰值相对均值尖峰")
	add(DimClusterSpikeCueSSRFRedir, "cluster_spike_cue_ssrf_redir", "SSRF/跳转火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "SSRF/跳转火苗峰值相对均值尖峰")
	add(DimClusterSpikeCueSSTIJNDI, "cluster_spike_cue_ssti_jndi", "SSTI/JNDI火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "SSTI/JNDI 火苗峰值相对均值尖峰")
	add(DimClusterSpikeCueDeserXXE, "cluster_spike_cue_deser_xxe", "反序列化/XXE火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "反序列化/XXE 火苗峰值相对均值尖峰")
	add(DimClusterSpikeCueNoSQLPromptAuth, "cluster_spike_cue_nosql_prompt_auth", "NoSQL/提示注入火苗峰值减均值", "c_spike_cue", InterpWhiteBox, ClusterMonotonicPos, "NoSQL/提示注入火苗峰值相对均值尖峰")

	// [76..79] parent-route baseline subspace deviation.
	add(DimClusterParentDevS1, "cluster_parent_dev_s1", "父路由S1偏离度", "c_parent_dev", InterpGreyBox, ClusterMonotonicPos, "子簇 S1 质心相对父路由基线的余弦偏离度")
	add(DimClusterParentDevS2, "cluster_parent_dev_s2", "父路由S2偏离度", "c_parent_dev", InterpGreyBox, ClusterMonotonicPos, "子簇 S2 质心相对父路由基线的余弦偏离度")
	add(DimClusterParentDevS3, "cluster_parent_dev_s3", "父路由S3偏离度", "c_parent_dev", InterpGreyBox, ClusterMonotonicPos, "子簇 S3 质心相对父路由基线的余弦偏离度")
	add(DimClusterParentDevS4, "cluster_parent_dev_s4", "父路由S4偏离度", "c_parent_dev", InterpGreyBox, ClusterMonotonicPos, "子簇 S4 质心相对父路由基线的余弦偏离度")

	// [80..95] relational, cardinality, monotonicity, outcome & timing.
	add(DimClusterParentReqShare, "cluster_parent_req_share", "子路由占父路由请求比", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "子路由簇请求数占父路由基线请求数比例")
	add(DimClusterParentActorShare, "cluster_parent_actor_share", "子路由占父路由主体比", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "子路由簇独立主体数占父路由主体数比例")
	add(DimClusterVolumeLog, "cluster_volume_log", "簇请求量对数", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "簇请求总数归一化对数")
	add(DimClusterRouteDiversity, "cluster_route_diversity", "路由多样性", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "独立路由数占簇请求数比例")
	add(DimClusterTargetDiversity, "cluster_target_diversity", "目标多样性", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "独立目标数占簇请求数比例")
	add(DimClusterFocusValDiversity, "cluster_focus_val_diversity", "焦点值多样性", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "独立焦点值数占簇请求数比例")
	add(DimClusterActorSpreadLog, "cluster_actor_spread_log", "主体散布对数", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "独立主体数归一化对数，分布式攻击高")
	add(DimClusterSharedIPSessionLog, "cluster_shared_ip_session_log", "共享IP会话数对数", "c_relational", InterpWhiteBox, ClusterMonotonicPos, "单 IP 最大并发会话数归一化对数")
	add(DimClusterIntIDMonotonicity, "cluster_int_id_monotonicity", "整数ID单调步进率", "c_relational", InterpWhiteBox, ClusterMonotonicPos, "主整数 ID 小步单调变化占转移比例")
	add(DimClusterAlertRatio, "cluster_alert_ratio", "告警占比", "c_relational", InterpWhiteBox, ClusterMonotonicPos, "携带 Alert 标记观测占簇比例")
	add(DimClusterReviewRatio, "cluster_review_ratio", "复核占比", "c_relational", InterpWhiteBox, ClusterMonotonicNone, "携带 Review 标记观测占簇比例")
	add(DimClusterAllMayResolveBenign, "cluster_all_may_resolve_benign", "全簇可判良性标识", "c_relational", InterpWhiteBox, ClusterMonotonicNeg, "1 表示簇满足所有良性自动消解约束")
	add(DimClusterEncodingDiversity, "cluster_encoding_diversity", "编码多样性", "c_relational", InterpWhiteBox, ClusterMonotonicPos, "簇内编码掩码去重位数占比")
	add(DimClusterIATMeanLog, "cluster_iat_mean_log", "IAT均值对数", "c_timing", InterpWhiteBox, ClusterMonotonicNone, "Welford 到达间隔均值归一化对数")
	add(DimClusterIATRegularity, "cluster_iat_regularity", "IAT节律规整度", "c_timing", InterpWhiteBox, ClusterMonotonicNone, "Welford IAT 规整度 1-CV*2.5，自动化机械节律高")
	add(DimClusterTimingBeaconAICadence, "cluster_timing_beacon_ai_cadence", "信标/AI节律最大值", "c_timing", InterpWhiteBox, ClusterMonotonicPos, "信标抖动或 AI 900ms 节律命中比例最大值")

	return specs
}

// ClusterVec is the site-agnostic 96d secondary-review feature vector. The
// raw 20 signed sketch bucket coordinates are stripped so downstream trees
// never overfit to site-specific header or URL names.
type ClusterVec [ClusterFeatureDim]float32

var clusterWhiteBoxDims = [44]int{
	0, 1, 2, 3, 4, 5, 6, 7,
	16, 17, 18, 19, 20, 21, 22, 23,
	32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43,
	48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
}

var clusterJitterDims = [12]int{
	DimSVecFocusScalarPurity,
	DimSVecFocusProseNat,
	DimSVecFocusLenLog,
	DimSVecFocusEntropy,
	DimSVecFocusSymbolDensity,
	DimSVecFocusQuoteImbalance,
	DimSVecFocusBracketDepth,
	DimSVecEvasionEncoding,
	DimSVecParamCountLog,
	DimSVecPrimaryRisk,
	DimSVecRespErrorAuth,
	DimSVecRespLeakAmpRTT,
}

func svecBlockStdDispersion(std *SVec, start, length int) float32 {
	if std == nil || length <= 0 {
		return 0
	}
	var sum float64
	for i := start; i < start+length && i < DimSVec; i++ {
		x := float64(std[i])
		sum += x * x
	}
	return svecClamp01(math.Sqrt(sum) / math.Sqrt(float64(length)))
}

func svecBuildClusterVec(s *StateClusterSummary, timing welfordTiming, encoding StateEncodingMask, parentCent *SVec, hasParent bool, parentCount, parentActors uint32) ClusterVec {
	var f ClusterVec
	if s == nil {
		return f
	}
	cent, std, peak := s.Centroid, s.Std, s.Peak
	// Mean white-box coordinates [0..43].
	for i, d := range clusterWhiteBoxDims {
		f[DimClusterMeanAuthPresence+i] = cent[d]
	}
	// Behavioral std coordinates [44..55] plus max attack cue std [56].
	for i, d := range clusterJitterDims {
		f[DimClusterStdFocusScalarPurity+i] = svecClamp01f(std[d])
	}
	maxCueStd := float32(0)
	for d := DimSVecCueSQLi; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if std[d] > maxCueStd {
			maxCueStd = std[d]
		}
	}
	f[DimClusterStdMaxAttackCue] = svecClamp01f(maxCueStd)
	// Signed-sketch block dispersion [57..59].
	f[DimClusterDispClientSketch] = svecBlockStdDispersion(&std, DimSVecClientStackSketch0, DimSVecClientStackSketchCnt)
	f[DimClusterDispEndpointSketch] = svecBlockStdDispersion(&std, DimSVecEndpointSchemaSketch0, DimSVecEndpointSchemaSketchCnt)
	f[DimClusterDispFocusSketch] = svecBlockStdDispersion(&std, DimSVecFocusRhythmSketch0, DimSVecFocusRhythmSketchCnt)
	// Peak attack cues [60..67].
	for i := 0; i < 8; i++ {
		f[DimClusterPeakCueSQLi+i] = svecClamp01f(peak[DimSVecCueSQLi+i])
	}
	// Peak-minus-mean task dilution spike [68..75].
	for i := 0; i < 8; i++ {
		f[DimClusterSpikeCueSQLi+i] = svecClamp01(float64(peak[DimSVecCueSQLi+i] - cent[DimSVecCueSQLi+i]))
	}
	// Parent-route subspace cosine deviation [76..79].
	if hasParent && parentCent != nil {
		for k := 0; k < 4; k++ {
			f[DimClusterParentDevS1+k] = svecSubspaceDeviation(&cent, parentCent, k*16, 16)
		}
	}
	// Relational, cardinality, monotonic-step, permission & timing [80..95].
	count := s.Count
	if count == 0 {
		count = 1
	}
	if hasParent && parentCount > 0 {
		f[DimClusterParentReqShare] = svecClamp01(float64(s.Count) / float64(parentCount))
	} else {
		f[DimClusterParentReqShare] = 1.0
	}
	if hasParent && parentActors > 0 {
		f[DimClusterParentActorShare] = svecClamp01(float64(s.UniqueActors) / float64(parentActors))
	} else {
		f[DimClusterParentActorShare] = 1.0
	}
	f[DimClusterVolumeLog] = svecClamp01(math.Log1p(float64(s.Count)) / math.Log1p(clusterVolumeLogScale))
	divDenom := max(count, s.TotalCount)
	f[DimClusterRouteDiversity] = svecClamp01(float64(s.UniqueRoutes) / float64(divDenom))
	f[DimClusterTargetDiversity] = svecClamp01(float64(s.UniqueTargets) / float64(divDenom))
	f[DimClusterFocusValDiversity] = svecClamp01(float64(s.UniqueFocusVals) / float64(divDenom))
	f[DimClusterActorSpreadLog] = svecClamp01(math.Log1p(float64(s.UniqueActors)) / math.Log1p(clusterActorLogScale))
	f[DimClusterSharedIPSessionLog] = svecClamp01(math.Log1p(float64(s.MaxSessionsOnIP)) / math.Log1p(clusterSharedIPSessionLogScale))
	f[DimClusterIntIDMonotonicity] = svecClamp01f(s.IntIDMonotonicRatio)
	f[DimClusterAlertRatio] = svecClamp01(float64(s.AlertCount) / float64(count))
	f[DimClusterReviewRatio] = svecClamp01(float64(s.ReviewCount) / float64(count))
	if s.MayResolveBenign {
		f[DimClusterAllMayResolveBenign] = 1.0
	}
	f[DimClusterEncodingDiversity] = svecClamp01(float64(bits.OnesCount16(uint16(encoding))) / clusterEncodingBitScale)
	f[DimClusterIATMeanLog] = svecClamp01(math.Log1p(float64(timing.MeanMs())) / math.Log1p(clusterIATScaleMs))
	f[DimClusterIATRegularity] = timing.Regularity()
	beacon := timing.JitterBeacon()
	aic := timing.AICadenceRatio()
	if beacon > aic {
		f[DimClusterTimingBeaconAICadence] = beacon
	} else {
		f[DimClusterTimingBeaconAICadence] = aic
	}
	return f
}
