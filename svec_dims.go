// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"net/netip"
	"unsafe"
)

// ==================== SVec (64d) State & Semantic Context Vector ====================
//
// SVec is the dense, portable, 64-dimensional companion to PVec. It is
// organized as four independent 16-dimensional subspaces:
//
//	S1 [ 0..15] Actor posture & soft client stack   (8 white-box + 8d signed sketch)
//	S2 [16..31] Endpoint topology & resource action (8 white-box + 8d signed sketch)
//	S3 [32..47] Focus field morphology & evasion    (12 white-box + 4d signed sketch)
//	S4 [48..63] Sub-threshold cues, genres & outcome (16 white-box)

const DimSVec = 64

type SVec [DimSVec]float32
type SQ8SVec [DimSVec]int8

// Subspace S1 [0..15]: actor posture and soft client stack.
const (
	DimSVecAuthPresence         = 0
	DimSVecBrowserNegotiation   = 1
	DimSVecAutomationTool       = 2
	DimSVecProxyHopAnomaly      = 3
	DimSVecHeaderCountLog       = 4
	DimSVecCookieDensity        = 5
	DimSVecTLSStackCoherence    = 6
	DimSVecSessionEntropy       = 7
	DimSVecClientStackSketch0   = 8
	DimSVecClientStackSketch1   = 9
	DimSVecClientStackSketch2   = 10
	DimSVecClientStackSketch3   = 11
	DimSVecClientStackSketch4   = 12
	DimSVecClientStackSketch5   = 13
	DimSVecClientStackSketch6   = 14
	DimSVecClientStackSketch7   = 15
	DimSVecClientStackSketchCnt = 8
)

// Subspace S2 [16..31]: endpoint topology and resource action.
const (
	DimSVecActionMutability        = 16
	DimSVecResourceGranularity     = 17
	DimSVecDynSlotNumeric          = 18
	DimSVecDynSlotOpaque           = 19
	DimSVecContainerComplexity     = 20
	DimSVecParamCountLog           = 21
	DimSVecBizAuthSensitive        = 22
	DimSVecBizContentIO            = 23
	DimSVecEndpointSchemaSketch0   = 24
	DimSVecEndpointSchemaSketch1   = 25
	DimSVecEndpointSchemaSketch2   = 26
	DimSVecEndpointSchemaSketch3   = 27
	DimSVecEndpointSchemaSketch4   = 28
	DimSVecEndpointSchemaSketch5   = 29
	DimSVecEndpointSchemaSketch6   = 30
	DimSVecEndpointSchemaSketch7   = 31
	DimSVecEndpointSchemaSketchCnt = 8
)

// Subspace S3 [32..47]: focus field morphology and evasion.
const (
	DimSVecFocusScalarPurity    = 32
	DimSVecFocusProseNat        = 33
	DimSVecFocusLenLog          = 34
	DimSVecFocusEntropy         = 35
	DimSVecFocusEntropyJump     = 36
	DimSVecFocusSymbolDensity   = 37
	DimSVecFocusQuoteImbalance  = 38
	DimSVecFocusBracketDepth    = 39
	DimSVecDecodeDepth          = 40
	DimSVecEvasionEncoding      = 41
	DimSVecFramingHPPAnom       = 42
	DimSVecFocusLocRole         = 43
	DimSVecFocusRhythmSketch0   = 44
	DimSVecFocusRhythmSketch1   = 45
	DimSVecFocusRhythmSketch2   = 46
	DimSVecFocusRhythmSketch3   = 47
	DimSVecFocusRhythmSketchCnt = 4
)

// Subspace S4 [48..63]: sub-threshold attack cues, genre suppressors and outcome.
const (
	DimSVecCueSQLi             = 48
	DimSVecCueXSS              = 49
	DimSVecCueCMDi             = 50
	DimSVecCuePathLFI          = 51
	DimSVecCueSSRFRedir        = 52
	DimSVecCueSSTIJNDI         = 53
	DimSVecCueDeserXXE         = 54
	DimSVecCueNoSQLPromptAuth  = 55
	DimSVecGenreProse          = 56
	DimSVecGenreCodeJS         = 57
	DimSVecGenreMarkupHTML     = 58
	DimSVecGenreCleanStructCfg = 59
	DimSVecCtxResolvedConf     = 60
	DimSVecPrimaryRisk         = 61
	DimSVecRespErrorAuth       = 62
	DimSVecRespLeakAmpRTT      = 63
)

// AllSVecDimSpecs returns the metadata for all 64 SVec dimensions.
func AllSVecDimSpecs() [DimSVec]DimSpec {
	const tier = 1
	var s [DimSVec]DimSpec
	add := func(idx int, name, cn, grp string, kind Interpretability, desc string) {
		s[idx] = DimSpec{Index: idx, Tier: tier, Name: name, CNName: cn, Group: grp, Kind: kind, Description: desc}
	}
	add(DimSVecAuthPresence, "svec_auth_presence", "鉴权存在度", "s1_actor", InterpWhiteBox, "0.0=无, 0.60=Cookie会话, 0.75=Basic/Digest, 0.90=API-Key, 1.00=Bearer/JWT")
	add(DimSVecBrowserNegotiation, "svec_browser_negotiation", "浏览器协商完备度", "s1_actor", InterpWhiteBox, "Mozilla/5.0 + Accept-Language + Sec-Fetch-* + client hints + Accept 完备度")
	add(DimSVecAutomationTool, "svec_automation_tool", "自动化工具度", "s1_actor", InterpWhiteBox, "扫描器/CLI SDK/AI Agent/缺失UA 自动化工具评分")
	add(DimSVecProxyHopAnomaly, "svec_proxy_hop_anomaly", "代理链异常度", "s1_actor", InterpWhiteBox, "X-Forwarded-For/X-Real-IP/Forwarded 跳数与伪造冲突异常")
	add(DimSVecHeaderCountLog, "svec_header_count_log", "请求头数量对数", "s1_actor", InterpWhiteBox, "ln(1+hdrCount)/ln(1+32)")
	add(DimSVecCookieDensity, "svec_cookie_density", "Cookie密度", "s1_actor", InterpWhiteBox, "ln(1+cookieCount)/ln(1+16)")
	add(DimSVecTLSStackCoherence, "svec_tls_stack_coherence", "TLS栈一致性", "s1_actor", InterpWhiteBox, "浏览器UA与现代TLS+GREEASE+h2一致性，弱/旧TLS低分，无TLS=0")
	add(DimSVecSessionEntropy, "svec_session_entropy", "会话凭据质量", "s1_actor", InterpWhiteBox, "观察到的会话/鉴权凭据值归一化熵与token质量")
	add(DimSVecClientStackSketch0, "svec_client_stack_sketch0", "客户端软栈投影0", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch1, "svec_client_stack_sketch1", "客户端软栈投影1", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch2, "svec_client_stack_sketch2", "客户端软栈投影2", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch3, "svec_client_stack_sketch3", "客户端软栈投影3", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch4, "svec_client_stack_sketch4", "客户端软栈投影4", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch5, "svec_client_stack_sketch5", "客户端软栈投影5", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch6, "svec_client_stack_sketch6", "客户端软栈投影6", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecClientStackSketch7, "svec_client_stack_sketch7", "客户端软栈投影7", "s1_sketch", InterpOpaque, "Header名/相邻Header二元组/UA核心/TLS元组带符号投影")
	add(DimSVecActionMutability, "svec_action_mutability", "动作变更度", "s2_endpoint", InterpWhiteBox, "HEAD/OPTIONS=0.05, GET=0.15, POST读=0.45, POST写=0.70, PUT/PATCH=0.85, DELETE=0.95, 自定义=1.0")
	add(DimSVecResourceGranularity, "svec_resource_granularity", "资源粒度", "s2_endpoint", InterpWhiteBox, "静态资源0, 集合/搜索0.35, 单条详情0.85, 批量导出1.0")
	add(DimSVecDynSlotNumeric, "svec_dyn_slot_numeric", "动态整数槽强度", "s2_endpoint", InterpWhiteBox, "路径{int}或主整数ID参数=1.0")
	add(DimSVecDynSlotOpaque, "svec_dyn_slot_opaque", "动态不透明槽强度", "s2_endpoint", InterpWhiteBox, "UUID/长十六进制动态资源槽强度")
	add(DimSVecContainerComplexity, "svec_container_complexity", "容器复杂度", "s2_endpoint", InterpWhiteBox, "无0, 查询0.25, 表单0.40, 扁平JSON0.60, 嵌套JSON/GraphQL/XML0.85, multipart/protobuf/序列化1.0")
	add(DimSVecParamCountLog, "svec_param_count_log", "参数数量对数", "s2_endpoint", InterpWhiteBox, "ln(1+paramCount)/ln(1+64)")
	add(DimSVecBizAuthSensitive, "svec_biz_auth_sensitive", "业务鉴权敏感度", "s2_endpoint", InterpWhiteBox, "登录/鉴权/token/凭据/管理接口敏感度")
	add(DimSVecBizContentIO, "svec_biz_content_io", "业务内容IO度", "s2_endpoint", InterpWhiteBox, "富文本/消息/上传/Webhook/RPC载荷工作负载信号")
	add(DimSVecEndpointSchemaSketch0, "svec_endpoint_schema_sketch0", "接口Schema投影0", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch1, "svec_endpoint_schema_sketch1", "接口Schema投影1", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch2, "svec_endpoint_schema_sketch2", "接口Schema投影2", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch3, "svec_endpoint_schema_sketch3", "接口Schema投影3", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch4, "svec_endpoint_schema_sketch4", "接口Schema投影4", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch5, "svec_endpoint_schema_sketch5", "接口Schema投影5", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch6, "svec_endpoint_schema_sketch6", "接口Schema投影6", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecEndpointSchemaSketch7, "svec_endpoint_schema_sketch7", "接口Schema投影7", "s2_sketch", InterpOpaque, "Method/静态路径段/动态槽/参数(位置,名,容器)带符号投影")
	add(DimSVecFocusScalarPurity, "svec_focus_scalar_purity", "焦点标量纯度", "s3_focus", InterpWhiteBox, "焦点字段 max(数字纯度,标识符纯度,哈希拟态)；无参数=1")
	add(DimSVecFocusProseNat, "svec_focus_prose_nat", "焦点自然文本度", "s3_focus", InterpWhiteBox, "焦点字段自然语言文本评分")
	add(DimSVecFocusLenLog, "svec_focus_len_log", "焦点长度对数", "s3_focus", InterpWhiteBox, "ln(1+focusLen)/ln(1+4096)")
	add(DimSVecFocusEntropy, "svec_focus_entropy", "焦点信息熵", "s3_focus", InterpWhiteBox, "焦点字段归一化Shannon熵 H/8")
	add(DimSVecFocusEntropyJump, "svec_focus_entropy_jump", "焦点熵跳变", "s3_focus", InterpWhiteBox, "焦点字段局部滑窗熵差")
	add(DimSVecFocusSymbolDensity, "svec_focus_symbol_density", "焦点符号密度", "s3_focus", InterpWhiteBox, "焦点字段特殊符号占比")
	add(DimSVecFocusQuoteImbalance, "svec_focus_quote_imbalance", "焦点引号失衡", "s3_focus", InterpWhiteBox, "引号密度与奇偶未闭合失衡")
	add(DimSVecFocusBracketDepth, "svec_focus_bracket_depth", "焦点括号嵌套", "s3_focus", InterpWhiteBox, "括号最大嵌套与失衡残差")
	add(DimSVecDecodeDepth, "svec_decode_depth", "嵌套解码深度", "s3_encoding", InterpWhiteBox, "嵌套解码层数/3")
	add(DimSVecEvasionEncoding, "svec_evasion_encoding", "编码逃逸综合度", "s3_encoding", InterpWhiteBox, "URL/双重URL/Unicode/HTML实体/Base64/overlong/GhostBits 综合逃逸分")
	add(DimSVecFramingHPPAnom, "svec_framing_hpp_anom", "HPP与组帧异常", "s3_encoding", InterpWhiteBox, "HPP合并重复参数/声明编码冲突/分块拆分/折叠头异常")
	add(DimSVecFocusLocRole, "svec_focus_loc_role", "焦点位置角色", "s3_focus", InterpWhiteBox, "0=无,0.2=path,0.4=query,0.6=body,0.8=header,1.0=cookie")
	add(DimSVecFocusRhythmSketch0, "svec_focus_rhythm_sketch0", "焦点节奏投影0", "s3_sketch", InterpOpaque, "焦点字段语法节奏与N-gram草图压缩投影")
	add(DimSVecFocusRhythmSketch1, "svec_focus_rhythm_sketch1", "焦点节奏投影1", "s3_sketch", InterpOpaque, "焦点字段语法节奏与N-gram草图压缩投影")
	add(DimSVecFocusRhythmSketch2, "svec_focus_rhythm_sketch2", "焦点节奏投影2", "s3_sketch", InterpOpaque, "焦点字段语法节奏与N-gram草图压缩投影")
	add(DimSVecFocusRhythmSketch3, "svec_focus_rhythm_sketch3", "焦点节奏投影3", "s3_sketch", InterpOpaque, "焦点字段语法节奏与N-gram草图压缩投影")
	add(DimSVecCueSQLi, "svec_cue_sqli", "亚阈值SQLi火苗", "s4_cues", InterpWhiteBox, "SQLi 家族亚阈值原语峰值")
	add(DimSVecCueXSS, "svec_cue_xss", "亚阈值XSS火苗", "s4_cues", InterpWhiteBox, "XSS 家族亚阈值原语峰值")
	add(DimSVecCueCMDi, "svec_cue_cmdi", "亚阈值CMDi火苗", "s4_cues", InterpWhiteBox, "CMDi/Code/WebShell 家族亚阈值原语峰值")
	add(DimSVecCuePathLFI, "svec_cue_path_lfi", "亚阈值Path/LFI火苗", "s4_cues", InterpWhiteBox, "路径穿越/敏感路径/扫描器亚阈值火苗")
	add(DimSVecCueSSRFRedir, "svec_cue_ssrf_redir", "亚阈值SSRF/跳转火苗", "s4_cues", InterpWhiteBox, "SSRF/开放重定向/URL权威风险亚阈值火苗")
	add(DimSVecCueSSTIJNDI, "svec_cue_ssti_jndi", "亚阈值SSTI/JNDI火苗", "s4_cues", InterpWhiteBox, "SSTI/JNDI 亚阈值火苗")
	add(DimSVecCueDeserXXE, "svec_cue_deser_xxe", "亚阈值反序列化/XXE火苗", "s4_cues", InterpWhiteBox, "反序列化/XXE/原型污染亚阈值火苗")
	add(DimSVecCueNoSQLPromptAuth, "svec_cue_nosql_prompt_auth", "亚阈值NoSQL/提示注入/鉴权篡改", "s4_cues", InterpWhiteBox, "NoSQL/LDAP/提示注入/CRLF/JWT篡改亚阈值火苗")
	add(DimSVecGenreProse, "svec_genre_prose", "散文体裁抑制", "s4_genre", InterpWhiteBox, "自然语言散文体裁抑制分")
	add(DimSVecGenreCodeJS, "svec_genre_code_js", "代码/JS体裁抑制", "s4_genre", InterpWhiteBox, "源码与压缩JS体裁抑制分")
	add(DimSVecGenreMarkupHTML, "svec_genre_markup_html", "HTML富文本体裁抑制", "s4_genre", InterpWhiteBox, "CMS富文本HTML文章体裁抑制分")
	add(DimSVecGenreCleanStructCfg, "svec_genre_clean_struct_cfg", "干净结构/配置体裁抑制", "s4_genre", InterpWhiteBox, "干净JSON/URI/系统配置体裁抑制分")
	add(DimSVecCtxResolvedConf, "svec_ctx_resolved_conf", "语境消歧置信", "s4_outcome", InterpWhiteBox, "1.0=语境/良性AST已消解, 0.5=干净完整通过, 0.0=未决Review或Alert")
	add(DimSVecPrimaryRisk, "svec_primary_risk", "首轮主风险分", "s4_outcome", InterpWhiteBox, "首轮检测器主风险分截断至[0,1]")
	add(DimSVecRespErrorAuth, "svec_resp_error_auth", "响应错误/鉴权反馈", "s4_outcome", InterpWhiteBox, "2xx/3xx=0, 401/403=0.85, 404=0.70, 其他4xx=0.50, 5xx=1.0")
	add(DimSVecRespLeakAmpRTT, "svec_resp_leak_amp_rtt", "响应泄露/放大/延迟", "s4_outcome", InterpWhiteBox, "max(respLeakScore, clamp01(latencyMs/4000))")
	return s
}

// ==================== Zero-consistent Soft LSH ====================

func svecIsSketchDim(i int) bool {
	return i >= DimSVecClientStackSketch0 && i < DimSVecClientStackSketch0+DimSVecClientStackSketchCnt ||
		i >= DimSVecEndpointSchemaSketch0 && i < DimSVecEndpointSchemaSketch0+DimSVecEndpointSchemaSketchCnt ||
		i >= DimSVecFocusRhythmSketch0 && i < DimSVecFocusRhythmSketch0+DimSVecFocusRhythmSketchCnt
}

func (v SVec) ClientSoftLSH() uint8 {
	return svecSoftLSH8(v[DimSVecClientStackSketch0 : DimSVecClientStackSketch0+8])
}
func (v SVec) EndpointSoftLSH() uint8 {
	return svecSoftLSH8(v[DimSVecEndpointSchemaSketch0 : DimSVecEndpointSchemaSketch0+8])
}
func (v SVec) FocusSoftLSH() uint8 {
	return svecSoftLSH4(v[DimSVecFocusRhythmSketch0 : DimSVecFocusRhythmSketch0+4])
}

func (q SQ8SVec) ClientSoftLSH() uint8 {
	return svecSoftLSH8Q8(q[DimSVecClientStackSketch0 : DimSVecClientStackSketch0+8])
}
func (q SQ8SVec) EndpointSoftLSH() uint8 {
	return svecSoftLSH8Q8(q[DimSVecEndpointSchemaSketch0 : DimSVecEndpointSchemaSketch0+8])
}
func (q SQ8SVec) FocusSoftLSH() uint8 {
	return svecSoftLSH4Q8(q[DimSVecFocusRhythmSketch0 : DimSVecFocusRhythmSketch0+4])
}

// svecPostureSoftLSH is an 8-bit white-box hyperplane signature over S3/S4
// morphology, attack-cue band, and outcome flags.
func svecPostureSoftLSH(v *SVec, flags StateFlags) uint8 {
	var x uint8
	if v == nil {
		if flags&(StateFlagAlert|StateFlagProtocolAnomaly|StateFlagIncomplete) != 0 {
			x |= 1 << 2
		}
		if flags&StateFlagReview != 0 {
			x |= 1 << 3
		}
		return x
	}
	maxCue := float32(0)
	for d := DimSVecCueSQLi; d <= DimSVecCueNoSQLPromptAuth; d++ {
		if v[d] > maxCue {
			maxCue = v[d]
		}
	}
	switch {
	case maxCue >= .70:
		x |= 3
	case maxCue >= .35:
		x |= 2
	case maxCue >= .12:
		x |= 1
	}
	if flags&(StateFlagAlert|StateFlagProtocolAnomaly|StateFlagIncomplete) != 0 {
		x |= 1 << 2
	}
	if flags&StateFlagReview != 0 {
		x |= 1 << 3
	}
	maxGenre := v[DimSVecGenreProse]
	if v[DimSVecGenreCodeJS] > maxGenre {
		maxGenre = v[DimSVecGenreCodeJS]
	}
	if v[DimSVecGenreMarkupHTML] > maxGenre {
		maxGenre = v[DimSVecGenreMarkupHTML]
	}
	if v[DimSVecGenreCleanStructCfg] > maxGenre {
		maxGenre = v[DimSVecGenreCleanStructCfg]
	}
	if maxGenre >= .45 {
		x |= 1 << 4
	}
	if v[DimSVecFocusScalarPurity] >= .80 {
		x |= 1 << 5
	}
	if v[DimSVecFocusQuoteImbalance] >= .35 || v[DimSVecFocusBracketDepth] >= .22 {
		x |= 1 << 6
	}
	if v[DimSVecEvasionEncoding] >= .40 || v[DimSVecFramingHPPAnom] >= .45 {
		x |= 1 << 7
	}
	return x
}

func svecSoftLSH8(v []float32) uint8 {
	var x uint8
	any := false
	for i := 0; i < 8; i++ {
		if v[i] == v[i] && v[i] != 0 {
			any = true
			if v[i] > 0 {
				x |= 1 << uint(i)
			}
		}
	}
	if !any {
		return 0
	}
	return x
}

func svecSoftLSH4(v []float32) uint8 {
	var x uint8
	any := false
	for i := 0; i < 4; i++ {
		if v[i] == v[i] && v[i] != 0 {
			any = true
			if v[i] > 0 {
				x |= 1 << uint(i)
			}
		}
	}
	if !any {
		return 0
	}
	return x
}

func svecSoftLSH8Q8(v []int8) uint8 {
	var x uint8
	for i := 0; i < 8; i++ {
		if v[i] > 0 {
			x |= 1 << uint(i)
		}
	}
	return x
}

func svecSoftLSH4Q8(v []int8) uint8 {
	var x uint8
	for i := 0; i < 4; i++ {
		if v[i] > 0 {
			x |= 1 << uint(i)
		}
	}
	return x
}

// ==================== Normalization & hybrid sign-preserving SQ8 ====================

func svecClamp01f(x float32) float32 {
	if math.IsNaN(float64(x)) || x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return x
}

func svecClamp01(x float64) float32 {
	if math.IsNaN(x) || x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

func svecClampSigned(x float32) float32 {
	if math.IsNaN(float64(x)) {
		return 0
	}
	if x > 1 {
		return 1
	}
	if x < -1 {
		return -1
	}
	return x
}

func svecNormalizeBlockInPlace(dst *SVec, start, end int) {
	var norm float64
	for i := start; i < end; i++ {
		v := dst[i]
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			v = 0
			dst[i] = 0
		}
		norm += float64(v) * float64(v)
	}
	if norm <= 0 {
		for i := start; i < end; i++ {
			dst[i] = 0
		}
		return
	}
	if math.Abs(norm-1) < 1e-6 {
		for i := start; i < end; i++ {
			dst[i] = svecClampSigned(dst[i])
		}
		return
	}
	inv := float32(1 / math.Sqrt(norm))
	for i := start; i < end; i++ {
		dst[i] = svecClampSigned(dst[i] * inv)
	}
}

// NormalizeSVecInto clamps the 44 white-box coordinates to [0,1] and
// independently L2-normalizes each signed sketch block.
func NormalizeSVecInto(dst *SVec, src *SVec) {
	if dst == nil {
		return
	}
	if src == nil {
		*dst = SVec{}
		return
	}
	if dst != src {
		*dst = *src
	}
	for i := 0; i < 8; i++ {
		dst[DimSVecAuthPresence+i] = svecClamp01f(dst[DimSVecAuthPresence+i])
	}
	for i := 0; i < 8; i++ {
		dst[DimSVecActionMutability+i] = svecClamp01f(dst[DimSVecActionMutability+i])
	}
	for i := 12 - 1; i >= 0; i-- {
		dst[DimSVecFocusScalarPurity+i] = svecClamp01f(dst[DimSVecFocusScalarPurity+i])
	}
	for i := 0; i < 16; i++ {
		dst[DimSVecCueSQLi+i] = svecClamp01f(dst[DimSVecCueSQLi+i])
	}
	svecNormalizeBlockInPlace(dst, DimSVecClientStackSketch0, DimSVecClientStackSketch0+DimSVecClientStackSketchCnt)
	svecNormalizeBlockInPlace(dst, DimSVecEndpointSchemaSketch0, DimSVecEndpointSchemaSketch0+DimSVecEndpointSchemaSketchCnt)
	svecNormalizeBlockInPlace(dst, DimSVecFocusRhythmSketch0, DimSVecFocusRhythmSketch0+DimSVecFocusRhythmSketchCnt)
}

// QuantizeSQ8 stores white-box [0,1] dims at full 0..255 precision in int8
// bit patterns and signed sketch dims symmetrically at -127..127, never
// collapsing a non-zero sketch coordinate to zero.
func (v SVec) QuantizeSQ8() SQ8SVec {
	var q SQ8SVec
	for i := 0; i < DimSVec; i++ {
		if svecIsSketchDim(i) {
			x := svecClampSigned(v[i])
			if x == 0 {
				q[i] = 0
				continue
			}
			qi := int(math.Round(float64(x * 127.0)))
			if qi == 0 {
				if x < 0 {
					qi = -1
				} else {
					qi = 1
				}
			}
			if qi > 127 {
				qi = 127
			} else if qi < -127 {
				qi = -127
			}
			q[i] = int8(qi)
		} else {
			u := uint8(math.Round(float64(svecClamp01f(v[i]) * 255.0)))
			q[i] = int8(u)
		}
	}
	return q
}

func (q SQ8SVec) Dequantize() SVec {
	var v SVec
	for i := 0; i < DimSVec; i++ {
		if svecIsSketchDim(i) {
			if q[i] == -128 {
				v[i] = -1.0
			} else {
				v[i] = float32(q[i]) / 127.0
			}
		} else {
			v[i] = float32(uint8(q[i])) / 255.0
		}
	}
	return v
}

// ==================== StateEnvelope & StateObservation (128B) ====================

type StateFlags uint16

const (
	StateFlagAlert StateFlags = 1 << iota
	StateFlagReview
	StateFlagIncomplete
	StateFlagProtocolAnomaly
	StateFlagMayResolveBenign
	StateFlagHasPrimaryIntID
	StateFlagHasSession
	StateFlagHasResponse
	StateFlagSerializedContent
)

type StateEncodingMask uint16

const (
	StateEncodingURL StateEncodingMask = 1 << iota
	StateEncodingNestedURL
	StateEncodingHTMLEntity
	StateEncodingBackslashUnicode
	StateEncodingBase64Param
	StateEncodingOverlongUTF8
	StateEncodingGhostBits
	StateEncodingHPPMerged
	StateEncodingUnfoldedFraming
)

// Common aliases for callers using descriptive names.
const (
	StateEncodingDoubleURL      = StateEncodingNestedURL
	StateEncodingHTML           = StateEncodingHTMLEntity
	StateEncodingUnicodeEscape  = StateEncodingBackslashUnicode
	StateEncodingBase64         = StateEncodingBase64Param
	StateEncodingOverlong       = StateEncodingOverlongUTF8
	StateEncodingGhostBitsUTF16 = StateEncodingGhostBits
	StateEncodingHPP            = StateEncodingHPPMerged
	StateEncodingFraming        = StateEncodingUnfoldedFraming
)

const (
	stateEnvEncodingShift = 16
	stateEnvStatusShift   = 32
	stateEnvLatencyShift  = 48
	stateEnvFieldIDShift  = 32
	stateEnvIPHashShift   = 32
	stateEnvLow16Mask     = 0xFFFF
	stateEnvLow32Mask     = 0xFFFFFFFF
)

// StateEnvelope is the 64-byte fixed anchor block (8 x uint64).
type StateEnvelope struct {
	RecordID      uint64
	TimestampNs   int64
	SessionHash   uint64
	SourceNetKey  uint64 // high 32b: keyed IP hash; low 32b: keyed /24 (v4) or /48 (v6) prefix hash
	ExactRouteKey uint64 // public deterministic hash of Method + endpoint + normalized Host + method override
	FieldAndValID uint64 // high 32b: public focus field (loc,name) ID; low 32b: keyed focus value hash
	PrimaryIntID  int64
	FlagsMeta     uint64 // low->high 16b: StateFlags | StateEncodingMask | StatusCode | LatencyMsQ
}

func (e StateEnvelope) Flags() StateFlags {
	return StateFlags(uint16(e.FlagsMeta & stateEnvLow16Mask))
}
func (e StateEnvelope) EncodingMask() StateEncodingMask {
	return StateEncodingMask((e.FlagsMeta >> stateEnvEncodingShift) & stateEnvLow16Mask)
}
func (e StateEnvelope) StatusCode() uint16 {
	return uint16((e.FlagsMeta >> stateEnvStatusShift) & stateEnvLow16Mask)
}
func (e StateEnvelope) LatencyMs() uint16 {
	return uint16((e.FlagsMeta >> stateEnvLatencyShift) & stateEnvLow16Mask)
}
func (e StateEnvelope) FocusFieldID() uint32 {
	return uint32(e.FieldAndValID >> stateEnvFieldIDShift)
}
func (e StateEnvelope) FocusValueHash() uint32 {
	return uint32(e.FieldAndValID & stateEnvLow32Mask)
}
func (e StateEnvelope) IPHash32() uint32 {
	return uint32(e.SourceNetKey >> stateEnvIPHashShift)
}
func (e StateEnvelope) SubnetHash32() uint32 {
	return uint32(e.SourceNetKey & stateEnvLow32Mask)
}

// StateObservation is the 128-byte first-pass product (2 cache lines).
type StateObservation struct {
	Vec      SQ8SVec
	Envelope StateEnvelope
}

var _ [unsafe.Sizeof(StateEnvelope{}) - 64]byte
var _ [64 - unsafe.Sizeof(StateEnvelope{})]byte
var _ [unsafe.Sizeof(StateObservation{}) - 128]byte
var _ [128 - unsafe.Sizeof(StateObservation{})]byte

// ObserveMeta supplies optional out-of-band context for one observation.
// TenantSalt keys sensitive identity hashes; vector coordinates and route or
// field structural IDs never depend on it.
type ObserveMeta struct {
	RecordID          uint64
	TimestampNs       int64
	TenantSalt        [32]byte
	ClientAddr        netip.Addr
	TLS               *TLSInfo
	StatusCode        int
	LatencyMs         float64
	RespLeakScore     float32
	SessionKey        []byte               // optional host-supplied trusted session/conn credential override (highest priority P6)
	RouteKey          string               // optional host-supplied explicit route/RPC method override (e.g. "/order.OrderService/GetOrder")
	TrustProxyHeaders bool                 // when true, allow extracting SourceNetKey from XFF/CF-Connecting-IP/X-Real-IP if ClientAddr is unset/private/loopback
	Lexicon           *StateExtractLexicon // optional custom precompiled lexicon; nil uses DefaultStateExtractLexicon()
}

func svecPackFlagsMeta(flags StateFlags, enc StateEncodingMask, status int, latencyMs float64) uint64 {
	var st uint16
	if status > 0 && status <= stateEnvLow16Mask {
		st = uint16(status)
	}
	var lat uint16
	if latencyMs > 0 && !math.IsNaN(latencyMs) {
		if latencyMs >= float64(stateEnvLow16Mask) {
			lat = stateEnvLow16Mask
		} else {
			lat = uint16(math.Round(latencyMs))
		}
	}
	return uint64(uint16(flags)) |
		uint64(uint16(enc))<<stateEnvEncodingShift |
		uint64(st)<<stateEnvStatusShift |
		uint64(lat)<<stateEnvLatencyShift
}

// ==================== Public fixed-seed hashing & projections ====================

const (
	svecSketchSeed uint64 = 0x9e3779b97f4a7c15

	svecDomainClientHeader uint64 = 0x9f66418aa8df5e4e
	svecDomainClientBigram uint64 = 0xc1954daeeb6dcadd
	svecDomainClientUA     uint64 = 0x94a126a4668eadf6
	svecDomainClientTLS    uint64 = 0x082efa98ec4e6c89
	svecDomainEndpoint     uint64 = 0x452821e638d01377
	svecDomainEndpointDyn  uint64 = 0xbe5466cf34e90c6c
	svecDomainEndpointPrm  uint64 = 0xc0ac29b7c97c50dd
	svecDomainS3Sketch     uint64 = 0x3f84d5b5b5470917
	svecDomainNgram        uint64 = 0x9216d5d98979fb1b
	svecDomainRoute        uint64 = 0xd1310ba698dfb5ac
	svecDomainField        uint64 = 0x2ffd72dbd01adfb7
	svecDomainSession      uint64 = 0xb8e1afed6a267e96
	svecDomainFocusVal     uint64 = 0xba7c9045f12c7f99
	svecDomainIP           uint64 = 0x24a19947b3916cf7
	svecDomainSubnet       uint64 = 0x0801f2e2858efc16
)

func svecMix64(x uint64) uint64 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func svecHashUpdate(h uint64, b []byte) uint64 {
	for i := 0; i < len(b); i++ {
		h = (h ^ uint64(b[i])) * 0x100000001b3
	}
	return h
}

func svecHashLowerUpdate(h uint64, b []byte) uint64 {
	for i := 0; i < len(b); i++ {
		h = (h ^ uint64(lexFoldByte(b[i]))) * 0x100000001b3
	}
	return h
}

func svecHashStringUpdate(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 0x100000001b3
	}
	return h
}

func svecHashLowerStringUpdate(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(lexFoldByte(s[i]))) * 0x100000001b3
	}
	return h
}

func svecProjectHashed(block []float32, h uint64, weight float32) {
	if weight == 0 || len(block) == 0 {
		return
	}
	h = svecMix64(h)
	idx := h & uint64(len(block)-1)
	if h>>63 != 0 {
		block[idx] -= weight
	} else {
		block[idx] += weight
	}
}

func svecProjectToken(block []float32, domain uint64, token []byte, weight float32) {
	h := svecSketchSeed ^ domain ^ uint64(len(token))*0x9e3779b97f4a7c15
	h = svecHashUpdate(h, token)
	svecProjectHashed(block, h, weight)
}

func svecProjectLowerToken(block []float32, domain uint64, token []byte, weight float32) {
	h := svecSketchSeed ^ domain ^ uint64(len(token))*0x9e3779b97f4a7c15
	h = svecHashLowerUpdate(h, token)
	svecProjectHashed(block, h, weight)
}

func svecProjectStringToken(block []float32, domain uint64, token string, weight float32) {
	h := svecSketchSeed ^ domain ^ uint64(len(token))*0x9e3779b97f4a7c15
	h = svecHashStringUpdate(h, token)
	svecProjectHashed(block, h, weight)
}

func svecProjectLowerStringToken(block []float32, domain uint64, token string, weight float32) {
	h := svecSketchSeed ^ domain ^ uint64(len(token))*0x9e3779b97f4a7c15
	h = svecHashLowerStringUpdate(h, token)
	svecProjectHashed(block, h, weight)
}

func svecProjectBigram(block []float32, domain uint64, prev, cur []byte, weight float32) {
	svecProjectLowerToken(block, domain, prev, weight)
	svecProjectLowerToken(block, domain^0x94d049bb133111eb, cur, weight)
}

func svecProjectParam(block []float32, domain uint64, loc, container uint8, name string, weight float32) {
	h := svecSketchSeed ^ domain ^ uint64(len(name)+2)*0x9e3779b97f4a7c15
	h = (h ^ uint64(loc)) * 0x100000001b3
	h = (h ^ uint64(container)) * 0x100000001b3
	h = svecHashLowerStringUpdate(h, name)
	svecProjectHashed(block, h, weight)
}

func svecProjectValue(block []float32, domain uint64, idx uint64, value float32) {
	if value == 0 {
		return
	}
	h := svecSketchSeed ^ domain ^ idx*0x9e3779b97f4a7c15
	svecProjectHashed(block, h, value)
}

// ==================== Shared S4 projection helpers ====================

func svecProjectS4CuesFrom2x(dst *SVec, peakFn func(int) float32) {
	if dst == nil || peakFn == nil {
		return
	}
	p := func(d int) float32 { return svecClamp01f(peakFn(d)) }
	dst[DimSVecCueSQLi] = max(p(DimPrimSQLDML), max(p(DimPrimSQLFunc), max(p(DimPrimTautology), max(p(Dim2xSubSQLiUnionStack), p(Dim2xSubSQLiTimeError)))))
	dst[DimSVecCueXSS] = max(p(DimPrimXSSTagDOM), max(p(DimPrimXSSEventProto), max(p(Dim2xSubXSSBreakout), p(Dim2xSubXSSDOMSink))))
	dst[DimSVecCueCMDi] = max(p(DimPrimCmdShellMeta), max(p(DimPrimCmdBinOS), max(p(DimPrimWebShellCode), max(p(Dim2xSubCMDiUnix), p(Dim2xSubCMDiWinPS)))))
	dst[DimSVecCuePathLFI] = max(p(DimPrimPathTraversal), max(p(DimPrimSensitivePath), p(DimReconScannerSignal)*.7))
	dst[DimSVecCueSSRFRedir] = max(p(DimPrimSSRFNetScheme), max(p(Dim2xSubOpenRedirect), p(Dim2xSubURLAuthorityRisk)))
	dst[DimSVecCueSSTIJNDI] = max(p(DimPrimTemplateExpr), max(p(Dim2xSubJNDILookup), p(Dim2xSubSSTIEngine)))
	dst[DimSVecCueDeserXXE] = max(p(DimPrimDeserMagic), max(p(DimPrimXXEEntity), max(p(Dim2xSubDeserJavaJSON), max(p(Dim2xSubDeserPHPPy), p(Dim2xFormatProtoAnomaly)))))
	dst[DimSVecCueNoSQLPromptAuth] = max(p(DimPrimNoSQLLDAP), max(p(DimPrimPromptInj), max(p(Dim2xSubCRLFHeaderSplit), p(Dim2xSubAuthJWTTamper))))
}

func svecProjectS4GenresFrom2x(dst *SVec, peakFn func(int) float32) {
	if dst == nil || peakFn == nil {
		return
	}
	p := func(d int) float32 { return svecClamp01f(peakFn(d)) }
	dst[DimSVecGenreProse] = p(Dim2xSuppressProse)
	dst[DimSVecGenreCodeJS] = max(p(Dim2xSuppressSourceCode), p(Dim2xSuppressMinifiedJS))
	dst[DimSVecGenreMarkupHTML] = p(Dim2xSuppressArticleHTML)
	dst[DimSVecGenreCleanStructCfg] = max(p(Dim2xSuppressCleanStruct), max(p(Dim2xSuppressSafeURI), p(DimBenignConfigSysSignal)))
}

// ==================== Keyed privacy hashing ====================

func svecKeyedSeed(salt [32]byte, domain uint64) uint64 {
	h := svecSketchSeed ^ domain ^ 0xa5a5a5a55a5a5a5a
	for i := 0; i < len(salt); i++ {
		h = (h ^ uint64(salt[i])) * 0x100000001b3
	}
	return svecMix64(h)
}

func svecKeyedHashWithSeed(seed uint64, data []byte) uint64 {
	h := svecHashUpdate(seed, data)
	return svecMix64(h)
}

func svecKeyedHash64(salt [32]byte, domain uint64, data []byte) uint64 {
	return svecKeyedHashWithSeed(svecKeyedSeed(salt, domain), data)
}

func svecKeyedHash32(salt [32]byte, domain uint64, data []byte) uint32 {
	h := svecKeyedHash64(salt, domain, data)
	return uint32(h ^ (h >> 32))
}

func svecPublicFieldID(loc ParamLocation, name string) uint32 {
	h := svecSketchSeed ^ svecDomainField ^ uint64(svecLocIndex(loc))
	h = svecHashLowerStringUpdate(h, name)
	h = svecMix64(h)
	return uint32(h ^ (h >> 32))
}

func svecSourceNetKey(salt [32]byte, addr netip.Addr) uint64 {
	if !addr.IsValid() {
		return 0
	}
	addr = addr.Unmap()
	if addr.Is4() {
		a := addr.As4()
		var pref [4]byte
		pref[0], pref[1], pref[2] = a[0], a[1], a[2]
		hi := uint64(svecKeyedHash32(salt, svecDomainIP, a[:]))
		lo := uint64(svecKeyedHash32(salt, svecDomainSubnet, pref[:]))
		return hi<<stateEnvIPHashShift | lo
	}
	a := addr.As16()
	var pref [16]byte
	copy(pref[:6], a[:6])
	hi := uint64(svecKeyedHash32(salt, svecDomainIP, a[:]))
	lo := uint64(svecKeyedHash32(salt, svecDomainSubnet, pref[:]))
	return hi<<stateEnvIPHashShift | lo
}

// ==================== Shared scalar helpers ====================

func svecLocIndex(loc ParamLocation) uint8 {
	switch loc {
	case LocPath:
		return 0
	case LocQuery:
		return 1
	case LocBody:
		return 2
	case LocHeader:
		return 3
	case LocCookie:
		return 4
	default:
		return 0
	}
}

func svecLocRole(loc ParamLocation) float32 {
	switch loc {
	case LocPath:
		return .20
	case LocQuery:
		return .40
	case LocBody:
		return .60
	case LocHeader:
		return .80
	case LocCookie:
		return 1.0
	default:
		return 0
	}
}

func svecContainsFoldBytes(b []byte, needle string) bool {
	return asciiContainsFold(b, needle)
}

func svecContainsFoldString(s string, needle string) bool {
	return asciiContainsFold(stringBytesView(s), needle)
}

func svecBytesEqualFoldASCII(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if asciiLowerLUT[b[i]] != asciiLowerLUT[s[i]] {
			return false
		}
	}
	return true
}

func svecHasFoldPrefix(b []byte, s string) bool {
	return httpHasPrefixFold(b, s)
}

func svecHasFoldPrefixString(s, prefix string) bool {
	return httpHasPrefixFold(stringBytesView(s), prefix)
}

func svecLowerStringEqual(s, lit string) bool {
	if len(s) != len(lit) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if asciiLowerLUT[s[i]] != asciiLowerLUT[lit[i]] {
			return false
		}
	}
	return true
}

func svecParseInt64Digits(b []byte) (int64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	limit := uint64(math.MaxInt64)
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if v > (limit-d)/10 {
			return 0, false
		}
		v = v*10 + d
	}
	return int64(v), true
}
