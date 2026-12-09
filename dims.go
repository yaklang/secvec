package secvec

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Unified Matryoshka vector dimensions:
//
//	PVec   ( 64d) : [0..63]    L7 Core Payload Layer (44 white-box + 8 syntax rhythm + 12 N-gram sketch)
//	PVec2x (128d) : [0..127]   PVec + [64..87] Extended Payload Refinement + [88..127] HTTP Protocol & Interaction
//	PVec4x (256d) : [0..255]   PVec2x + [128..191] Transport/TLS/Session/RawProto + [192..255] Wide Multi-Scale Sketch
const (
	Dim       = 64
	DimPVec   = 64
	Dim2x     = 128
	DimPVec2x = 128
	Dim4x     = 256
	DimPVec4x = 256

	ExplicitDimCount   = 40
	TransitionDimStart = 40
	TransitionDimCount = 8
	SketchDimStart     = 48
	SketchDimCount     = 12
)

// PVec is the 64-dimensional L7 core payload security vector.
type PVec [DimPVec]float32

// Vec64 is a backward-compatible alias for PVec.
type Vec64 = PVec

// PVec2x is the 128-dimensional nested vector (PVec[0..63] + ExtPayload[64..87] + HTTP[88..127]).
type PVec2x [DimPVec2x]float32

// PVec4x is the 256-dimensional full-stack nested vector (PVec2x[0..127] + Transport[128..191] + WideSketch[192..255]).
type PVec4x [DimPVec4x]float32

// Scalar-quantized INT8 representations (1 byte per dimension, <0.002 cosine error).
type (
	SQ8PVec   [DimPVec]int8
	SQ8Vec64  = SQ8PVec
	SQ8PVec2x [DimPVec2x]int8
	SQ8PVec4x [DimPVec4x]int8
)

// ValidInputDim reports whether d is one of the three supported Matryoshka dimensions (64, 128, 256).
func ValidInputDim(d int) bool {
	return d == DimPVec || d == DimPVec2x || d == DimPVec4x
}

// ==================== Strict Prefix Identity & Orthogonal Upgrade/Downgrade ====================

// To2x extracts the exact 128-dimensional prefix PVec2x from a PVec4x (bit-identical).
func (v PVec4x) To2x() PVec2x {
	var out PVec2x
	copy(out[:], v[:DimPVec2x])
	return out
}

// ToPVec extracts the exact 64-dimensional prefix PVec from a PVec4x (bit-identical).
func (v PVec4x) ToPVec() PVec {
	var out PVec
	copy(out[:], v[:DimPVec])
	return out
}

// ToPVec extracts the exact 64-dimensional prefix PVec from a PVec2x (bit-identical).
func (v PVec2x) ToPVec() PVec {
	var out PVec
	copy(out[:], v[:DimPVec])
	return out
}

// Upgrade2x zero-pads a 64d PVec into the 128d PVec2x space.
// Uncollected HTTP context presence masks (Dim2xHasHTTPCtx, Dim2xHasRespCtx) are automatically 0.
func (v PVec) Upgrade2x() PVec2x {
	var out PVec2x
	copy(out[:DimPVec], v[:])
	return out
}

// Upgrade4x zero-pads a 64d PVec into the 256d PVec4x space.
// Both HTTP and Transport presence masks are automatically 0.
func (v PVec) Upgrade4x() PVec4x {
	var out PVec4x
	copy(out[:DimPVec], v[:])
	return out
}

// Upgrade4x zero-pads a 128d PVec2x into the 256d PVec4x space.
// Uncollected Transport presence mask (Dim4xHasTransportCtx) is automatically 0.
func (v PVec2x) Upgrade4x() PVec4x {
	var out PVec4x
	copy(out[:DimPVec2x], v[:])
	return out
}

// Slice helpers for polymorphic dynamic-dimension APIs.
func (v PVec) Slice() []float32   { return v[:] }
func (v PVec2x) Slice() []float32 { return v[:] }
func (v PVec4x) Slice() []float32 { return v[:] }

// ==================== Dimension Index Constants [0..255] ====================

// Tier 1 [0..63]: Core L7 Payload Dimensions (PVec).
const (
	// Group 1A [0..7]: Morphology & Data Type Purity (White-box)
	DimNumericPurity    = 0
	DimAlphaIdentPurity = 1
	DimHashLike         = 2
	DimB64JWTLike       = 3
	DimStructuredLike   = 4
	DimURIPathLike      = 5
	DimNaturalTextLike  = 6
	DimBinaryCtrlRatio  = 7

	// Group 1B [8..15]: Scale, Information Entropy & Symbol Richness (White-box)
	DimPayloadLenLog   = 8
	DimShannonEntropy  = 9
	DimEntropyJump     = 10
	DimSymbolRichness  = 11
	DimSymbolDensity   = 12
	DimCaseFlipRate    = 13
	DimRepeatRunRatio  = 14
	DimTokenSwitchRate = 15

	// Group 1C [16..23]: Encoding Nesting & Structural Imbalance (White-box)
	DimURLEncodeDensity  = 16
	DimNestedEncodeDepth = 17
	DimQuoteImbalance    = 18
	DimBracketNesting    = 19
	DimCommentNullSignal = 20
	DimWeirdWhitespace   = 21
	DimEscapeDensity     = 22
	DimHeadTailDiverge   = 23

	// Group 1D [24..39]: Canonicalized Security Primitive Probes (White-box)
	DimPrimSQLDML        = 24
	DimPrimSQLFunc       = 25
	DimPrimTautology     = 26
	DimPrimXSSTagDOM     = 27
	DimPrimXSSEventProto = 28
	DimPrimCmdShellMeta  = 29
	DimPrimCmdBinOS      = 30
	DimPrimPathTraversal = 31
	DimPrimSensitivePath = 32
	DimPrimSSRFNetScheme = 33
	DimPrimTemplateExpr  = 34
	DimPrimDeserMagic    = 35
	DimPrimXXEEntity     = 36
	DimPrimNoSQLLDAP     = 37
	DimPrimWebShellCode  = 38
	DimPrimPromptInj     = 39
	// [40..47] = 8d Grey-box Syntax Markov Transition Rhythm
	// [48..59] = 12d Opaque Signed Byte 3/4-gram JL Sketch
	// Group 1E [60..63]: Traffic Context, System Config & Unicode Evasion (4d White-box)
	DimCrawlerBotSignal      = 60 // Known search/AI/infra crawler UA, robots.txt, sitemap.xml, /.well-known discovery (anti-smuggling gated)
	DimReconScannerSignal    = 61 // Automated security scanner UA & sensitive admin/debug/backup endpoint recon probe (CWE-200/T1595)
	DimBenignConfigSysSignal = 62 // Clean systemd/Nginx/YAML/TOML/log config block or OpenAPI relative $ref suppressor
	DimEvasionUnicodeSplit   = 63 // Unicode fullwidth/overlong UTF-8/IIS %u/%c0/hex-literal/tag-split obfuscation evasion signal
)

// Tier 2 [64..127]: Extended Payload Refinement & Code/JS/Article Suppressors [64..87] + HTTP WAF/NDR Layer [88..127] (PVec2x).
const (
	// Sub-block 2A [64..83]: Extended Payload Sub-Primitives & Code/JS/Article Suppressors (20d White-box)
	Dim2xSubSQLiUnionStack   = 64 // UNION SELECT / stacked query (; DROP/INSERT/UPDATE) sub-primitive
	Dim2xSubSQLiTimeError    = 65 // Time-delay (SLEEP/WAITFOR/pg_sleep) & error-extraction SQLi sub-primitive
	Dim2xSubXSSBreakout      = 66 // Quote/tag attribute context breakout ("><, ' on, </script>)
	Dim2xSubXSSDOMSink       = 67 // JS execution & DOM exfiltration sink (document.cookie, eval, fetch, atob)
	Dim2xSubDeserJavaJSON    = 68 // Java native serialization & Fastjson/Jackson/Struts gadget sub-primitive
	Dim2xSubDeserPHPPy       = 69 // PHP Object (O:N:") & Python Pickle (__reduce__/cos\nsystem) sub-primitive
	Dim2xSubCMDiUnix         = 70 // Unix shell (/bin/sh, ${IFS}, $(), backticks, curl|sh) sub-primitive
	Dim2xSubCMDiWinPS        = 71 // Windows cmd.exe / PowerShell (-enc, certutil, %COMSPEC%) sub-primitive
	Dim2xSubJNDILookup       = 72 // Specific ${jndi:...} lookup & unrolled nested lookup co-occurrence
	Dim2xSubSSTIEngine       = 73 // Template engine object graph traversal (__mro__, __globals__, T(java...))
	Dim2xEvasionPackerObfusc = 74 // Malicious packer/evasion obfuscation (JSFuck, eval(function(p,a,c,k)), hex-array, non-alnum XOR, GhostBits)
	Dim2xFormatProtoAnomaly  = 75 // Prototype pollution (__proto__/constructor.prototype) & C format-string (%n%n/%x%x%x) primitive
	Dim2xSuppressProse       = 76 // Benign suppressor: grammatical EN/CJK sentence/article prose without breakout syntax
	Dim2xSuppressMinifiedJS  = 77 // Benign suppressor: production minified/bundled JS (.min.js, Webpack/Vite/UMD/ESM/_0x AST-balanced bundle)
	Dim2xSuppressSourceCode  = 78 // Benign suppressor: multi-language engineering source code (Go/Py/Java/TS/C/CSS, git diff, SQL DDL)
	Dim2xSuppressArticleHTML = 79 // Benign suppressor: rich-text CMS HTML article (<p>/<div>/<h1>/<ul>/<a>) & Markdown tutorial doc
	Dim2xSuppressSafeURI     = 80 // Benign suppressor: RFC-clean public HTTP(S) URL, clean route path, or standard email
	Dim2xSuppressCleanStruct = 81 // Benign suppressor: balanced clean JSON/GraphQL/signed-JWT/regex without exploit sinks
	Dim2xMultiPrimConfirm    = 82 // High-precision WAF confirmation: syntax/encoding breakout co-occurring with execution primitive & zero suppressors
	Dim2xShortProbeRisk      = 83 // Short-payload (<=14B) high-risk probe detector (%0Aid, '|id|', ${7*7}, @(1+2), or 0=0#)
	// Sub-block 2A-ext [84..87]: Dedicated Disambiguated Sub-Primitives (4d White-box)
	Dim2xSubOpenRedirect     = 84 // Dedicated OpenRedirect parser-differential & userinfo-spoof primitive (CWE-601)
	Dim2xSubCRLFHeaderSplit  = 85 // Dedicated CRLF / HTTP response header splitting primitive (CWE-113)
	Dim2xSubAuthJWTTamper    = 86 // Dedicated JWT alg:none / jku / x5u / kid / unsigned tamper primitive (CWE-287)
	Dim2xSubURLAuthorityRisk = 87 // Dedicated URL authority/host risk (IMDS/obfuscated-IP/K8s/OOB=0.95+, localhost/RFC1918=0.78, public=0)

	// Sub-block 2B [88..119]: HTTP Application WAF & NDR Req/Resp Interaction (32d White-box)
	Dim2xHasHTTPCtx           = 88  // 1.0 when HTTP context is populated, 0.0 for bare payload
	Dim2xHasRespCtx           = 89  // 1.0 when paired HTTP response is populated
	Dim2xParamLocCode         = 90  // 0.0=whole-flow, 0.2=path, 0.4=query, 0.6=body, 0.8=header, 1.0=cookie
	Dim2xHTTPMethodRisk       = 91  // HTTP verb mutation risk (GET=0.15, POST=0.65, PUT=0.80, DELETE=0.92, custom=1.0)
	Dim2xHTTPPathDepth        = 92  // Normalized URL path segment depth
	Dim2xHTTPPathDynRatio     = 93  // Ratio of dynamic ({int}/{uuid}/{hex}) segments in path
	Dim2xHTTPIsStaticExt      = 94  // Static frontend asset extension (.js/.css/.png/.woff)
	Dim2xHTTPIsAuthLogin      = 95  // Login / OAuth / SSO / credential exchange endpoint & payload indicator
	Dim2xHTTPIsAdmin          = 96  // Admin / management / config / script endpoint indicator
	Dim2xHTTPIsBulkExport     = 97  // Bulk export / backup / dataset download route or attachment indicator
	Dim2xHTTPIsUpload         = 98  // Multipart form upload / binary file upload indicator
	Dim2xHTTPIsWebhookRPC     = 99  // Webhook callback / JSON-RPC / GraphQL / MCP invocation indicator
	Dim2xHTTPDebugProbe       = 100 // Metadata/debug exposure probe (/.env, /.git, /actuator, /openapi, /swagger)
	Dim2xHTTPBrowserUA        = 101 // Interactive browser User-Agent + Sec-Fetch / Accept-Language coherence
	Dim2xHTTPScannerUA        = 102 // Automated scanner / CLI / SDK / AI-Agent User-Agent signal
	Dim2xHTTPHasAuth          = 103 // Presence of Authorization header or session Cookie
	Dim2xHTTPMaxParamAtk      = 104 // Max attack primitive activation across all parameters in the HTTP request
	Dim2xHTTPAnomParamRat     = 105 // Fraction of parameters deviating from clean scalar/identifier purity
	Dim2xHTTPStatus2xx3xx     = 106 // 1.0 for 2xx, 0.5 for 3xx redirect
	Dim2xHTTPStatus401403     = 107 // 1.0 for 401/403 access denied or auth challenge
	Dim2xHTTPStatus404        = 108 // 1.0 for 404/400/422 expected client error
	Dim2xHTTPStatus5xx        = 109 // 1.0 for 5xx Server Error
	Dim2xHTTPRespIsJSON       = 110 // 1.0 when response is structured JSON API payload
	Dim2xHTTPRespIsHTML       = 111 // 1.0 when response is HTML page document
	Dim2xHTTPRespAmpDump      = 112 // High response amplification / attachment download / bulk record dump signal
	Dim2xHTTPLeakStackSQL     = 113 // Unhandled stack trace / SQL error message leak (CWE-209)
	Dim2xHTTPLeakSecret       = 114 // .env / private key / cloud AK credential leak (CWE-200)
	Dim2xHTTPLeakDirList      = 115 // Web server directory listing exposure (CWE-548)
	Dim2xHTTPEchoCmd          = 116 // OS command execution output echo (uid=0, root:x:0:0, ipconfig)
	Dim2xHTTPCoupling         = 117 // Inbound exploit × outbound echo/leak/5xx/bulk-dump compromise coupling
	Dim2xHTTPWAFBypassHdr     = 118 // WAF/ACL bypass & smuggling header probe (X-Original-URL, X-Forwarded-For:127.0.0.1, CL+TE)
	Dim2xHTTPWebShellInteract = 119 // Encrypted WebShell (Behinder/Godzilla/AntSword) non-browser dynamic-script high-entropy POST->200
	// [120..127] = 8d Opaque HTTP Route + Header-Key + Response-Schema Sketch
	Dim2xHTTPSketchStart = 120
	Dim2xHTTPSketchCount = 8
)

// Tier 3 [128..255]: Transport / TLS / Session Timing / Raw Protocol [128..191] + Wide Sketch [192..255] (PVec4x).
const (
	// Sub-block 3A [128..175]: 48d White-box L4/TLS/Session/Raw-Protocol Metrics
	Dim4xHasTransportCtx     = 128 // 1.0 when WireInput transport/session telemetry is present
	Dim4xWireIsUDP           = 129 // 1.0 for UDP, 0.0 for TCP
	Dim4xWirePktCountLog     = 130 // Normalized log of packet count in flow/window
	Dim4xWireBytesUpLog      = 131 // Normalized log of client->server bytes
	Dim4xWireBytesDownLog    = 132 // Normalized log of server->client bytes
	Dim4xWireDirAsymmetry    = 133 // Directional byte asymmetry |up-down|/(up+down)
	Dim4xWirePktSizeMean     = 134 // Mean payload bytes per packet / 1500
	Dim4xWirePktSizeStd      = 135 // Stddev of payload bytes per packet / 750
	Dim4xWireTinyFragRatio   = 136 // Fraction of tiny payload segments (<16B) — TCP split WAF bypass
	Dim4xWireChunkSplit      = 137 // 1-byte / micro HTTP chunked transfer encoding evasion score
	Dim4xWireMTUFullRatio    = 138 // Fraction of near-MTU (>=1350B) segments
	Dim4xWireZeroPayloadRat  = 139 // Fraction of empty-payload control packets
	Dim4xTCPSynRatio         = 140 // SYN packet ratio (SYN flood / scan)
	Dim4xTCPRstFinAnomaly    = 141 // RST tear-down or FIN/URG/Xmas abnormal flag ratio
	Dim4xTCPPshDensity       = 142 // PSH small-segment interactive write density
	Dim4xTCPRetransRatio     = 143 // Retransmission / overlapping segment ratio
	Dim4xTCPTinyWindow       = 144 // Zero or tiny (<256B) advertised TCP receive window
	Dim4xSlowlorisScore      = 145 // Long hold duration + trickle byte rate + incomplete request SlowDoS score
	Dim4xConnDurationLog     = 146 // Normalized log of connection duration in ms
	Dim4xLowBpsAnomaly       = 147 // Abnormally low byte/sec rate on sustained open connection
	Dim4xTLSPresent          = 148 // 1.0 when TLS handshake / metadata is present
	Dim4xTLSLegacyVer        = 149 // SSLv3 / TLS 1.0 / TLS 1.1 legacy version risk
	Dim4xTLSWeakCipher       = 150 // Weak / RC4 / NULL / EXPORT / anonymous cipher suite risk
	Dim4xTLSBrowserJA        = 151 // Modern browser TLS extension + GREASE + h2 ALPN coherence
	Dim4xTLSAutoToolJA       = 152 // Headless CLI / scanner / custom script TLS handshake profile
	Dim4xTLSSNIMissingIP     = 153 // Missing SNI, IP-literal SNI, or SNI != HTTP Host fronting mismatch
	Dim4xTLSSNIEntropy       = 154 // Shannon entropy of SNI hostname label
	Dim4xTLSSNIDGALike       = 155 // DGA domain morphology score (consonant clusters, digit-letter mix, length)
	Dim4xTLSCertSelfAnom     = 156 // Self-signed, expired, untrusted, or CN-mismatched certificate anomaly
	Dim4xTLSNonHTTPALPN      = 157 // Non-HTTP ALPN or custom binary over standard web port
	Dim4xIATMeanLog          = 158 // Normalized log of mean inter-arrival time (ms)
	Dim4xIATRegularity       = 159 // Periodic regularity 1 - CV(IAT) on multi-second intervals (C2 heartbeat)
	Dim4xIATJitterBeacon     = 160 // C2 beacon periodicity with bounded 5%-20% jitter signature
	Dim4xSessBurstRate       = 161 // High request burst rate per second within session
	Dim4xSess4xxRatio        = 162 // Session 400/401/403/404 error response ratio
	Dim4xSessPathDiversity   = 163 // Unique paths / total requests ratio (horizontal directory/API sweep)
	Dim4xSessAuthFailStreak  = 164 // Normalized consecutive auth failure streak
	Dim4xAIAgentThinkCadence = 165 // LLM think-time cadence (0.8s-6s pause post-response + zero static assets)
	Dim4xAIAgentClueFollow   = 166 // Next request immediately targets hidden path/header clue from prior response
	Dim4xDNSTunnelLike       = 167 // Long high-entropy subdomain labels + TXT/NULL DNS covert tunnel score
	Dim4xProtoSSHBanner      = 168 // SSH-2.0- banner / binary packet protocol indicator
	Dim4xProtoMySQLWire      = 169 // MySQL wire greeting / command packet magic
	Dim4xProtoRedisRESP      = 170 // Redis RESP (*N\r\n$M\r\n / CONFIG SET) cleartext protocol magic
	Dim4xProtoSMBRDPLDAP     = 171 // SMB (\xffSMB/\xfeSMB), RDP TPKT, or ASN.1 BER LDAP binary frame magic
	Dim4xProtoJRMPJDWP       = 172 // Java JRMP (JRMI\x00\x02K), JDWP-Handshake, or Dubbo binary magic
	Dim4xProtoSOCKSTunnel    = 173 // SOCKS4/5 handshake or covert proxy tunnel magic
	Dim4xWireRawEntropy      = 174 // Raw L4 stream high-entropy opaque/encrypted binary score
	Dim4xProtoPortMismatch   = 175 // Detected wire protocol mismatches standard destination port (e.g. SSH on :80)
	Dim4xSessQPSLog          = 176 // Normalized log of per-source session QPS: ln(1+RPS)/ln(501)
	Dim4xSessParamFuzzRate   = 177 // High-frequency same-endpoint parameter mutation/fuzzing rate (SQLMap/ffuf/Intruder)
	Dim4xSessMultiVectorAtk  = 178 // Single-source cross-CWE multi-vector attack family diversity score
	Dim4xSessErrorStorm      = 179 // High-frequency 4xx/5xx error storm score (distinguishes active scanner from 200-OK SPA asset burst)
	Dim4xSessUAJAMismatch    = 180 // Claimed browser HTTP User-Agent vs non-browser TLS JA3/JA4 / zero-static-asset spoofing mismatch
	Dim4xSessPostMutationRat = 181 // Session high-frequency state-mutating POST/PUT/DELETE ratio
	Dim4xSessEgressExfil     = 182 // NDR outbound / sustained high-entropy data exfiltration or implant stream score
	Dim4xAttackerScore       = 183 // Real-time composite attacker attribution confidence [0..1] ("Who is attacking?")

	// [184..191] = 8d Grey-box Packet Size × Direction × IAT Rhythm Spectrum
	Dim4xPktRhythmStart = 184
	Dim4xPktRhythmCount = 8

	// Sub-block 3B [192..255] = 64d Opaque High-Capacity Multi-Scale Wide Sketch
	Dim4xWideSketchStart = 192
	Dim4xWideSketchCount = 64
)

// Interpretability classifies how human-readable a vector coordinate is.
type Interpretability string

const (
	InterpWhiteBox Interpretability = "whitebox" // Directly human-readable metric in [0, 1]
	InterpGreyBox  Interpretability = "greybox"  // Compressed Markov / spectral rhythm in [-1, 1]
	InterpOpaque   Interpretability = "opaque"   // Machine-only signed hashed JL sketch
)

// DimSpec describes the exact semantics and tier membership of one vector coordinate [0..255].
type DimSpec struct {
	Index       int              `json:"index"`
	Tier        int              `json:"tier"` // 1 = PVec(64), 2 = PVec2x(128), 3 = PVec4x(256)
	Name        string           `json:"name"`
	CNName      string           `json:"cn_name"`
	Group       string           `json:"group"`
	Kind        Interpretability `json:"kind"`
	Description string           `json:"description"`
}

var allDimSpecs = func() [DimPVec4x]DimSpec {
	var s [DimPVec4x]DimSpec
	add := func(idx, tier int, name, cn, grp string, kind Interpretability, desc string) {
		s[idx] = DimSpec{
			Index: idx, Tier: tier, Name: name, CNName: cn,
			Group: grp, Kind: kind, Description: desc,
		}
	}

	// ==================== Tier 1 [0..63]: PVec ====================
	add(0, 1, "numeric_purity", "纯数字度", "t1_morphology", InterpWhiteBox, "纯整数/浮点数值纯净度（混入非数字字符阶跃折半衰减）")
	add(1, 1, "alpha_ident_purity", "纯字母/标识符度", "t1_morphology", InterpWhiteBox, "纯大小写字母或干净变量标识符纯净度")
	add(2, 1, "hash_like", "Hash/UUID拟态", "t1_morphology", InterpWhiteBox, "MD5/SHA十六进制摘要或8-4-4-4-12标准UUID拟态指数")
	add(3, 1, "b64_jwt_like", "Base64/JWT拟态", "t1_morphology", InterpWhiteBox, "标准/URL安全Base64块或三段式JWT令牌拟态指数")
	add(4, 1, "structured_data_like", "结构化KV/JSON度", "t1_morphology", InterpWhiteBox, "JSON/XML/URL-Query键值对闭合结构吻合度")
	add(5, 1, "uri_path_like", "URL/文件路径度", "t1_morphology", InterpWhiteBox, "URI协议头或目录斜杠层级路径结构强度")
	add(6, 1, "natural_text_like", "自然语言度", "t1_morphology", InterpWhiteBox, "英文元辅音自然比例或连续合法UTF-8中文语句吻合度")
	add(7, 1, "binary_ctrl_ratio", "二进制/控制符率", "t1_morphology", InterpWhiteBox, "不可见控制字符及非UTF-8原始高字节二进制占比")

	add(8, 1, "payload_len_log", "Payload长度对数", "t1_scale_entropy", InterpWhiteBox, "归一化对数长度 min(ln(1+L)/ln(4097), 1)")
	add(9, 1, "shannon_entropy", "全局信息熵", "t1_scale_entropy", InterpWhiteBox, "字节Shannon信息熵 H(X)/8")
	add(10, 1, "entropy_local_jump", "局部熵突变", "t1_scale_entropy", InterpWhiteBox, "24B滑窗最大最小熵差（识别正常前缀拼接高熵编码载荷）")
	add(11, 1, "symbol_richness", "符号丰度", "t1_scale_entropy", InterpWhiteBox, "去重特殊标点/运算符种类数除以 min(L, 20)")
	add(12, 1, "symbol_density", "特殊符号密度", "t1_scale_entropy", InterpWhiteBox, "特殊符号总字节数占总长度比例")
	add(13, 1, "case_flip_rate", "大小写翻转率", "t1_scale_entropy", InterpWhiteBox, "相邻字母大小写高频交替比例（抓sElEcT绕过与随机编码）")
	add(14, 1, "repeat_run_ratio", "重复游程比", "t1_scale_entropy", InterpWhiteBox, "连续相同字节或短周期重复模式强度（溢出填充与../../../）")
	add(15, 1, "token_switch_rate", "词元切换密度", "t1_scale_entropy", InterpWhiteBox, "语法角色边界切换频率（衡量AST/注入表达式复杂度）")

	add(16, 1, "url_encode_density", "URL编码密度", "t1_encoding_syntax", InterpWhiteBox, "%XX 百分号编码覆盖字节比例")
	add(17, 1, "nested_encode_depth", "嵌套编码深度", "t1_encoding_syntax", InterpWhiteBox, "双重URL/Unicode/Hex/HTML实体/Log4j展开嵌套编码深度")
	add(18, 1, "quote_imbalance", "引号密度与失衡", "t1_encoding_syntax", InterpWhiteBox, "单双反引号密度叠加奇数未闭合阶跃惩罚")
	add(19, 1, "bracket_nesting", "括号嵌套与失衡", "t1_encoding_syntax", InterpWhiteBox, "圆/方/花括号最大嵌套层数与左右失衡残差")
	add(20, 1, "comment_null_signal", "注释与截断信号", "t1_encoding_syntax", InterpWhiteBox, "-- / /**/ / /*! / # 注释符与 %00 空字节截断信号")
	add(21, 1, "weird_whitespace", "异常空白绕过", "t1_encoding_syntax", InterpWhiteBox, "Tab/CR/LF/内联注释替代普通空格比例及CRLF信号")
	add(22, 1, "escape_density", "转义反斜杠密度", "t1_encoding_syntax", InterpWhiteBox, "反斜杠及十六进制/Unicode转义序列密度")
	add(23, 1, "head_tail_diverge", "首尾形态异构度", "t1_encoding_syntax", InterpWhiteBox, "前半段与后半段6类语法角色分布L1散度")

	add(24, 1, "prim_sql_dml", "SQL查询原语", "t1_attack_primitive", InterpWhiteBox, "规范化后SELECT/UNION/FROM/WHERE等SQL子句词边界共现度")
	add(25, 1, "prim_sql_func", "SQL函数/盲注原语", "t1_attack_primitive", InterpWhiteBox, "SLEEP/WAITFOR/BENCHMARK/EXTRACTVALUE/系统元数据表原语")
	add(26, 1, "prim_tautology", "逻辑永真结构", "t1_attack_primitive", InterpWhiteBox, "OR/AND布尔连接符与永真比较算子(1=1, 'a'='a')结构")
	add(27, 1, "prim_xss_tag_dom", "XSS标签/DOM原语", "t1_attack_primitive", InterpWhiteBox, "script/svg/img/iframe标签与document/window/alert汇点")
	add(28, 1, "prim_xss_event_proto", "XSS事件/伪协议", "t1_attack_primitive", InterpWhiteBox, "on*=事件处理器与javascript:/vbscript:/data:伪协议")
	add(29, 1, "prim_cmd_shell_meta", "Shell管道元结构", "t1_attack_primitive", InterpWhiteBox, "; / | / && / || / 反引号 / $() / ${IFS} 命令分隔结构")
	add(30, 1, "prim_cmd_bin_os", "OS敏感命令词根", "t1_attack_primitive", InterpWhiteBox, "sh/bash/powershell/cmd/whoami/curl/wget/nc等系统命令词根")
	add(31, 1, "prim_path_traversal", "目录穿越原语", "t1_attack_primitive", InterpWhiteBox, "规范化解码后 ../ 与 ..\\ 跨目录回溯深度")
	add(32, 1, "prim_sensitive_path", "高敏文件路径", "t1_attack_primitive", InterpWhiteBox, "/etc/passwd, /proc/self, .env, .git/config, win.ini, id_rsa锚点")
	add(33, 1, "prim_ssrf_net_scheme", "SSRF内网/协议", "t1_attack_primitive", InterpWhiteBox, "云元数据IP/回环私网/进制变形IP及gopher/dict/ldap/file协议")
	add(34, 1, "prim_template_expr", "模板/EL表达式", "t1_attack_primitive", InterpWhiteBox, "{{...}}, ${...}, #{...}, __class__, Runtime表达式定界与反射链")
	add(35, 1, "prim_deser_magic", "反序列化特征", "t1_attack_primitive", InterpWhiteBox, "rO0AB/aced0005/@type/PHP序列化O:/Python Pickle魔数与Gadget")
	add(36, 1, "prim_xxe_entity", "XXE外部实体", "t1_attack_primitive", InterpWhiteBox, "<!DOCTYPE/<!ENTITY/SYSTEM/PUBLIC及php://filter包装器")
	add(37, 1, "prim_nosql_ldap", "NoSQL/LDAP注入", "t1_attack_primitive", InterpWhiteBox, "$ne/$gt/$where/$regex操作符、GraphQL内省与LDAP括号通配")
	add(38, 1, "prim_webshell_code", "WebShell动态执行", "t1_attack_primitive", InterpWhiteBox, "eval/assert/base64_decode/passthru及冰蝎哥斯拉载荷调用链")
	add(39, 1, "prim_prompt_inj", "Prompt注入原语", "t1_attack_primitive", InterpWhiteBox, "中英文指令覆盖、套取SystemPrompt与角色分隔符伪造原语")

	for i := 0; i < 8; i++ {
		idx := 40 + i
		add(idx, 1, fmt.Sprintf("syntax_rhythm_%d", i), fmt.Sprintf("语法转移谱#%d", i),
			"t1_syntax_rhythm", InterpGreyBox, "6类语法角色6x6二阶马尔可夫转移频率Walsh正交投影分量")
	}
	for i := 0; i < 12; i++ {
		idx := 48 + i
		add(idx, 1, fmt.Sprintf("ngram_sketch_%d", i), fmt.Sprintf("字节N-gram指纹#%d", i),
			"t1_ngram_sketch", InterpOpaque, "归一化字节3/4-gram带符号SplitMix64随机投影分量")
	}
	add(60, 1, "traffic_crawler_bot", "合规爬虫/robots.txt特征", "t1_traffic_context", InterpWhiteBox, "主流搜索引擎/AI爬虫/探活UA与robots.txt/sitemap.xml/ads.txt/.well-known标准发现特征（含抗夹带门控）")
	add(61, 1, "traffic_recon_scanner", "扫描器/敏感端点探测", "t1_traffic_context", InterpWhiteBox, "自动化安全扫描器指纹(sqlmap/nuclei/nikto/ffuf/xray等)及管理后台/调试/备份敏感端点测绘探测(CWE-200)")
	add(62, 1, "suppress_config_sys", "系统配置/OpenAPI抑制", "t1_traffic_context", InterpWhiteBox, "干净systemd/Nginx/YAML/TOML/结构化日志及OpenAPI相对$ref引用块抑制信号")
	add(63, 1, "evasion_unicode_split", "Unicode/全宽/超长编码绕过", "t1_traffic_context", InterpWhiteBox, "IIS全宽%uff0e/%u2215、超长UTF-8(%c0%ae/%e0%80%ae)、畸形%c0%qf、十六进制0x2e路径与标签/引号拆分混淆绕过信号")

	// ==================== Tier 2 [64..127]: PVec2x ====================
	add(64, 2, "sub_sqli_union_stack", "SQL联合/堆叠子原语", "t2_ext_payload", InterpWhiteBox, "UNION [ALL] SELECT 或分号堆叠 DDL/DML 精确语法配对强度")
	add(65, 2, "sub_sqli_time_error", "SQL时间/报错子原语", "t2_ext_payload", InterpWhiteBox, "延时盲注函数参数结构与报错注入函数精确匹配度")
	add(66, 2, "sub_xss_breakout", "XSS属性/标签逃逸", "t2_ext_payload", InterpWhiteBox, "\">< / ' on / </script> 等上下文闭合逃逸序列强度")
	add(67, 2, "sub_xss_dom_sink", "XSS脚本执行汇点", "t2_ext_payload", InterpWhiteBox, "document.cookie/eval(/Function(/atob(/fetch( 脚本执行与外带汇点")
	add(68, 2, "sub_deser_java_json", "Java/JSON反序列化细分", "t2_ext_payload", InterpWhiteBox, "Java原生序列化头与Fastjson/Jackson @type类加载链细分信号")
	add(69, 2, "sub_deser_php_py", "PHP/Pickle反序列化细分", "t2_ext_payload", InterpWhiteBox, "PHP对象序列化长度格式 O:N:\" 与 Python Pickle 操作码细分信号")
	add(70, 2, "sub_cmdi_unix", "Unix命令注入细分", "t2_ext_payload", InterpWhiteBox, "Unix管道/子Shell/${IFS}//bin/sh/反弹Shell组合特征")
	add(71, 2, "sub_cmdi_win_ps", "Win/PS命令注入细分", "t2_ext_payload", InterpWhiteBox, "cmd /c、powershell -enc、certutil、%COMSPEC% Windows命令特征")
	add(72, 2, "sub_jndi_lookup", "JNDI远程查找专有原语", "t2_ext_payload", InterpWhiteBox, "展开后 ${jndi:(ldap|rmi|dns|ldaps):// 精确共现（区分JNDI与SSTI）")
	add(73, 2, "sub_ssti_engine", "SSTI模板反射链细分", "t2_ext_payload", InterpWhiteBox, "Jinja2双花括号对象链与SpEL/Freemarker类方法调用细分特征")
	add(74, 2, "evasion_packer_obfusc", "恶意Packer/无字母混淆", "t2_ext_payload", InterpWhiteBox, "JSFuck/eval(p,a,c,k)/十六进制数组拼装/无字母异或WebShell/GhostBits绕过特征")
	add(75, 2, "format_proto_anomaly", "原型链污染/格式化串", "t2_ext_payload", InterpWhiteBox, "__proto__/constructor.prototype原型链污染及%n%n/%x%x格式化字符串漏洞原语")
	add(76, 2, "suppress_prose", "自然语句/长文抑制器", "t2_benign_suppress", InterpWhiteBox, "含自然句法结构的完整中英文对话与文章段落（无闭合逃逸语法）")
	add(77, 2, "suppress_minified_js", "JS压缩混淆代码抑制器", "t2_benign_suppress", InterpWhiteBox, "Webpack/Vite/Terser/UMD/ESM前端压缩混淆JS Bundle特征（抑制DOM/函数误报）")
	add(78, 2, "suppress_source_code", "多语言工程源码抑制器", "t2_benign_suppress", InterpWhiteBox, "Go/Python/Java/TS/C/CSS工程源代码、Git补丁与合法参数化SQL DDL特征")
	add(79, 2, "suppress_article_html", "富文本/技术文章抑制器", "t2_benign_suppress", InterpWhiteBox, "Markdown技术文章代码围栏与无事件脚本注入的干净CMS富文本排版HTML特征")
	add(80, 2, "suppress_safe_uri", "合规URL/路由/邮箱抑制", "t2_benign_suppress", InterpWhiteBox, "标准公网HTTPS链接、REST业务路径或合规邮箱格式且无内网SSRF/逃逸符号")
	add(81, 2, "suppress_clean_struct", "合规结构化数据抑制器", "t2_benign_suppress", InterpWhiteBox, "括号引号严格配平的干净JSON/GraphQL查询/标准签名JWT/纯正则特征")
	add(82, 2, "multi_prim_confirm", "多原语交叉确认锚", "t2_ext_payload", InterpWhiteBox, "语法/编码逃逸与执行原语共现且零业务抑制器的高置信WAF拦截信号")
	add(83, 2, "short_probe_risk", "短载荷高危探针分", "t2_ext_payload", InterpWhiteBox, "<=14B短载荷中的换行命令/管道闭合/算术模板/永真探针特征")

	add(84, 2, "sub_open_redirect", "开放重定向欺骗原语", "t2_ext_payload", InterpWhiteBox, "协议相对 //evil.com、反斜杠\\/、权威 userinfo@evil 与 redirect=外域 开放重定向欺骗强度 (CWE-601)")
	add(85, 2, "sub_crlf_header_split", "CRLF响应头拆分原语", "t2_ext_payload", InterpWhiteBox, "CRLF (%0d%0a) 与 Set-Cookie/Location/Transfer-Encoding HTTP 响应拆分原语 (CWE-113)")
	add(86, 2, "sub_auth_jwt_tamper", "认证/JWT篡改原语", "t2_ext_payload", InterpWhiteBox, "JWT alg:none、jku/x5u/kid 注入与无签名尾点令牌篡改原语 (CWE-287)")
	add(87, 2, "sub_url_authority_risk", "URL主机/权威高危度", "t2_ext_payload", InterpWhiteBox, "URL 主机权威风险分层：云元数据/进制混淆IP/K8s/OOB外带(0.95+) vs 本地回环/RFC1918(0.78) vs 正常公网(0)")

	add(88, 2, "has_http_ctx", "存在HTTP上下文", "t2_http_ctx", InterpWhiteBox, "掩码位：1.0表示携带HTTP请求/响应上下文，0.0表示纯裸Payload")
	add(89, 2, "has_resp_ctx", "存在HTTP响应", "t2_http_ctx", InterpWhiteBox, "掩码位：1.0表示已关联HTTP响应报文")
	add(90, 2, "param_loc_code", "参数所属位置编码", "t2_http_ctx", InterpWhiteBox, "0=整包聚合, 0.2=Path, 0.4=Query, 0.6=Body, 0.8=Header, 1.0=Cookie")
	add(91, 2, "http_method_risk", "HTTP方法写风险", "t2_http_req", InterpWhiteBox, "GET/HEAD=0.15, POST=0.65, PUT/PATCH=0.80, DELETE=0.92, 非常规方法=1.0")
	add(92, 2, "http_path_depth", "URL目录深度", "t2_http_req", InterpWhiteBox, "归一化URL路径层级深度")
	add(93, 2, "http_path_dyn_ratio", "动态路径段占比", "t2_http_req", InterpWhiteBox, "路径中 {int}/{uuid}/{hex} 动态段占总层级比例")
	add(94, 2, "http_is_static_ext", "静态资源后缀", "t2_http_req", InterpWhiteBox, "静态前端资源扩展名指示 (.js/.css/.png/.woff2等)")
	add(95, 2, "http_is_auth_login", "认证登录路由与载荷", "t2_http_req", InterpWhiteBox, "/login,/auth,/oauth,/sso,/token路由及口令换票参数特征")
	add(96, 2, "http_is_admin", "管理/动态脚本端点", "t2_http_req", InterpWhiteBox, "/admin,/manage,/config,/roles,.php,.jsp,/cgi-bin 管理或脚本特征")
	add(97, 2, "http_is_bulk_export", "批量导出/备份路由", "t2_http_req", InterpWhiteBox, "/export,/backup,/dump,.csv,.sql,.zip 批量数据导出请求特征")
	add(98, 2, "http_is_upload", "文件上传请求特征", "t2_http_req", InterpWhiteBox, "multipart/form-data、octet-stream或/upload文件上传特征")
	add(99, 2, "http_is_webhook_rpc", "Webhook/RPC/MCP特征", "t2_http_req", InterpWhiteBox, "/webhook,/callback,/rpc,/mcp,jsonrpc,graphql及回调签名头特征")
	add(100, 2, "http_debug_probe", "敏感元数据探测", "t2_http_req", InterpWhiteBox, "/.env,/.git,/actuator,/swagger,/openapi,/.well-known 探测信号")
	add(101, 2, "http_browser_ua", "标准浏览器UA度", "t2_http_req", InterpWhiteBox, "主流浏览器UA与Accept-Language/Sec-Fetch头一致性")
	add(102, 2, "http_scanner_ua", "扫描器/Agent指纹", "t2_http_req", InterpWhiteBox, "扫描器/curl/python/go-http/AI-Agent自动化客户端UA特征")
	add(103, 2, "http_has_auth", "携带鉴权凭据", "t2_http_req", InterpWhiteBox, "携带Authorization令牌或Cookie会话凭据指示")
	add(104, 2, "http_max_param_atk", "同包最大攻击原语", "t2_http_req", InterpWhiteBox, "当前HTTP请求所有参数中的最高攻击原语分值")
	add(105, 2, "http_anom_param_rat", "同包异常参数占比", "t2_http_req", InterpWhiteBox, "偏离干净标量/标识符形态的参数占比")
	add(106, 2, "http_status_2xx_3xx", "2xx/3xx成功重定向", "t2_http_resp", InterpWhiteBox, "响应状态码2xx为1.0，3xx为0.5")
	add(107, 2, "http_status_401_403", "401/403鉴权拦截", "t2_http_resp", InterpWhiteBox, "响应状态码401/403或登录挑战头信号")
	add(108, 2, "http_status_404", "404不存在状态", "t2_http_resp", InterpWhiteBox, "响应状态码404/400/422业务预期错误指示")
	add(109, 2, "http_status_5xx", "5xx服务端错误", "t2_http_resp", InterpWhiteBox, "响应状态码5xx异常指示")
	add(110, 2, "http_resp_is_json", "JSON结构响应", "t2_http_resp", InterpWhiteBox, "响应Content-Type或Body结构为JSON API数据")
	add(111, 2, "http_resp_is_html", "HTML文档响应", "t2_http_resp", InterpWhiteBox, "响应为HTML网页或前端静态脚本文档")
	add(112, 2, "http_resp_amp_dump", "响应膨胀与批量导出", "t2_http_resp", InterpWhiteBox, "attachment下载头、高体积放大比或密集记录行批量导出信号")
	add(113, 2, "http_leak_stack_sql", "堆栈/SQL报错泄露", "t2_http_resp", InterpWhiteBox, "响应体中SQL语法错误或异常调用栈泄露强度 (CWE-209)")
	add(114, 2, "http_leak_secret", "密钥/.env配置泄露", "t2_http_resp", InterpWhiteBox, "私钥/AKSK/.env/密码配置泄露强度 (CWE-200)")
	add(115, 2, "http_leak_dir_list", "目录遍历列表暴露", "t2_http_resp", InterpWhiteBox, "Index of / Web目录列表暴露强度 (CWE-548)")
	add(116, 2, "http_echo_cmd", "系统命令回显信号", "t2_http_resp", InterpWhiteBox, "uid=0/root:x:0:0/Windows IP Configuration等命令执行回显强度")
	add(117, 2, "http_coupling", "攻防因果得手耦合", "t2_http_resp", InterpWhiteBox, "入向攻击载荷与出向回显/报错/泄露/数据暴增的联合耦合度")
	add(118, 2, "http_waf_bypass_hdr", "WAF绕过与伪造走私头", "t2_http_req", InterpWhiteBox, "X-Original-URL/X-Rewrite-URL/X-Forwarded-For:127.0.0.1及CL+TE走私伪造头")
	add(119, 2, "http_webshell_interact", "加密WebShell通信拟态", "t2_http_resp", InterpWhiteBox, "非浏览器直连动态脚本发送高熵/Base64 POST并获紧凑200响应的冰蝎哥斯拉特征")

	for i := 0; i < 8; i++ {
		idx := 120 + i
		add(idx, 2, fmt.Sprintf("http_schema_sketch_%d", i), fmt.Sprintf("HTTP路由骨架指纹#%d", i),
			"t2_http_sketch", InterpOpaque, "归一化路由模板+Header键名+响应JSON/DOM骨架带符号哈希投影")
	}

	// ==================== Tier 3 [128..255]: PVec4x ====================
	add(128, 3, "has_transport_ctx", "存在传输层上下文", "t3_l4_geom", InterpWhiteBox, "掩码位：1.0表示携带L4/TLS/会话时序WireInput上下文")
	add(129, 3, "wire_is_udp", "UDP传输协议", "t3_l4_geom", InterpWhiteBox, "1.0为UDP流，0.0为TCP流")
	add(130, 3, "wire_pkt_count_log", "数据包总数对数", "t3_l4_geom", InterpWhiteBox, "流内数据包数量对数归一化值")
	add(131, 3, "wire_bytes_up_log", "上行字节对数", "t3_l4_geom", InterpWhiteBox, "客户端至服务端总载荷字节对数")
	add(132, 3, "wire_bytes_down_log", "下行字节对数", "t3_l4_geom", InterpWhiteBox, "服务端至客户端总载荷字节对数")
	add(133, 3, "wire_dir_asymmetry", "上下行流量不对称度", "t3_l4_geom", InterpWhiteBox, "|Up - Down| / (Up + Down) 方向失衡比")
	add(134, 3, "wire_pkt_size_mean", "平均包载荷长度", "t3_l4_geom", InterpWhiteBox, "单包平均载荷字节数除以标准MTU(1500)")
	add(135, 3, "wire_pkt_size_std", "包长标准差", "t3_l4_geom", InterpWhiteBox, "数据包载荷长度标准差除以750")
	add(136, 3, "wire_tiny_frag_ratio", "微小分片占比", "t3_l4_geom", InterpWhiteBox, "载荷<16B的微小TCP分段占比（抓WAF/IDS分片拆分绕过）")
	add(137, 3, "wire_chunk_split", "微Chunk拆分绕过", "t3_l4_geom", InterpWhiteBox, "HTTP Transfer-Encoding 1~3字节极碎Chunk拆分逃逸强度")
	add(138, 3, "wire_mtu_full_ratio", "满MTU大包占比", "t3_l4_geom", InterpWhiteBox, "载荷>=1350B的满载数据包占比（批量外带/大文件传输）")
	add(139, 3, "wire_zero_payload_rat", "空载荷控制包占比", "t3_l4_geom", InterpWhiteBox, "0字节载荷TCP控制包占比")

	add(140, 3, "tcp_syn_ratio", "TCP_SYN包占比", "t3_tcp_state", InterpWhiteBox, "SYN置位包比例（SYN扫描/半开洪泛）")
	add(141, 3, "tcp_rst_fin_anomaly", "RST/FIN/URG异常比", "t3_tcp_state", InterpWhiteBox, "RST异常断连或FIN/URG/Xmas畸形标志位比例")
	add(142, 3, "tcp_psh_density", "TCP_PSH推送密度", "t3_tcp_state", InterpWhiteBox, "PSH标志密集推送率（交互式Shell或逐字节注入）")
	add(143, 3, "tcp_retrans_ratio", "重传/乱序重叠率", "t3_tcp_state", InterpWhiteBox, "TCP重传或序列号重叠比例（IDS流重组逃逸信号）")
	add(144, 3, "tcp_tiny_window", "零窗/极小窗口异常", "t3_tcp_state", InterpWhiteBox, "TCP接收窗口<256B比例（Sockstress/慢速读DoS）")
	add(145, 3, "slowloris_score", "慢速连接耗尽指数", "t3_tcp_state", InterpWhiteBox, "长连接持续时间+超低字节速率+微小包组合Slowloris/RUDY评分")
	add(146, 3, "conn_duration_log", "连接持续时长对数", "t3_tcp_state", InterpWhiteBox, "归一化连接持续毫秒对数")
	add(147, 3, "low_bps_anomaly", "活跃流超低吞吐异常", "t3_tcp_state", InterpWhiteBox, "持续超过3秒但平均吞吐极低的挂起流特征")

	add(148, 3, "tls_present", "启用TLS加密层", "t3_tls_sni", InterpWhiteBox, "流包含TLS握手或TLS元数据指示")
	add(149, 3, "tls_legacy_ver", "老旧TLS版本风险", "t3_tls_sni", InterpWhiteBox, "SSLv3 / TLS1.0 / TLS1.1 降级或老旧版本风险")
	add(150, 3, "tls_weak_cipher", "弱加密套件风险", "t3_tls_sni", InterpWhiteBox, "NULL/RC4/EXPORT/匿名套件或超短套件列表异常")
	add(151, 3, "tls_browser_ja", "现代浏览器TLS指纹度", "t3_tls_sni", InterpWhiteBox, "GREASE扩展、丰富扩展数与h2/http1.1 ALPN吻合度")
	add(152, 3, "tls_auto_tool_ja", "自动化脚本TLS指纹度", "t3_tls_sni", InterpWhiteBox, "无GREASE、少量固定扩展的Go/Python/Java/扫描器TLS特征")
	add(153, 3, "tls_sni_missing_ip", "SNI缺失/IP直连/域前置", "t3_tls_sni", InterpWhiteBox, "SNI为空、填裸IP或SNI与HTTP Host不一致(Domain Fronting)")
	add(154, 3, "tls_sni_entropy", "SNI域名信息熵", "t3_tls_sni", InterpWhiteBox, "SNI主标签字符Shannon熵")
	add(155, 3, "tls_sni_dga_like", "SNI_DGA随机域名拟态", "t3_tls_sni", InterpWhiteBox, "辅音连缀比例、数字字母混杂度与长随机二级标签DGA指数")
	add(156, 3, "tls_cert_self_anom", "证书自签/过期/失配异常", "t3_tls_sni", InterpWhiteBox, "自签名证书、过期证书或CN/SAN不匹配C2常见特征")
	add(157, 3, "tls_non_http_alpn", "非Web_ALPN异构协议", "t3_tls_sni", InterpWhiteBox, "TLS协商非HTTP协议或未知私有ALPN标识")

	add(158, 3, "iat_mean_log", "包间隔均值对数", "t3_timing_session", InterpWhiteBox, "数据包到达间隔IAT均值毫秒对数")
	add(159, 3, "iat_regularity", "心跳周期规律度", "t3_timing_session", InterpWhiteBox, "1 - CV(IAT) 低变异系数周期性指标（抓固定间隔C2心跳）")
	add(160, 3, "iat_jitter_beacon", "抖动C2信标吻合度", "t3_timing_session", InterpWhiteBox, "带5%~20%受控随机抖动的周期性C2 Beacon时序评分")
	add(161, 3, "sess_burst_rate", "会话突发请求率", "t3_timing_session", InterpWhiteBox, "单源会话每秒高频并发/突发探测速率")
	add(162, 3, "sess_4xx_ratio", "会话4xx错误占比", "t3_timing_session", InterpWhiteBox, "单会话内400/401/403/404响应累计占比（目录/接口爆破）")
	add(163, 3, "sess_path_diversity", "会话路径发散度", "t3_timing_session", InterpWhiteBox, "单会话访问去重路径数与总请求数比值（横向测绘扫描）")
	add(164, 3, "sess_auth_fail_streak", "连续鉴权失败连击", "t3_timing_session", InterpWhiteBox, "会话连续登录/鉴权失败次数归一化值")
	add(165, 3, "ai_agent_think_cadence", "AI黑客推理停顿节奏", "t3_timing_session", InterpWhiteBox, "收到响应后0.8s~6s模型推理停顿+零静态资源加载的Agent节奏吻合度")
	add(166, 3, "ai_agent_clue_follow", "AI黑客线索追击耦合", "t3_timing_session", InterpWhiteBox, "紧随前序响应注释/Header/OpenAPI中隐藏路径发起精准请求的耦合分")

	add(167, 3, "dns_tunnel_like", "DNS隐蔽隧道指数", "t3_raw_proto", InterpWhiteBox, "超长高熵子域名标签+TXT/NULL查询+高频DNS载荷隧道特征")
	add(168, 3, "proto_ssh_banner", "SSH协议帧特征", "t3_raw_proto", InterpWhiteBox, "SSH-2.0-握手横幅与二进制包结构特征")
	add(169, 3, "proto_mysql_wire", "MySQL原生协议特征", "t3_raw_proto", InterpWhiteBox, "MySQL握手Greeting包与命令帧魔数特征")
	add(170, 3, "proto_redis_resp", "Redis_RESP未授权命令", "t3_raw_proto", InterpWhiteBox, "Redis *N\\r\\n$M\\r\\n RESP帧与CONFIG/SLAVEOF/EVAL高危指令特征")
	add(171, 3, "proto_smb_rdp_ldap", "SMB/RDP/LDAP二进制帧", "t3_raw_proto", InterpWhiteBox, "\\xffSMB/\\xfeSMB、TPKT/X.224 RDP与ASN.1 BER LDAP协议头特征")
	add(172, 3, "proto_jrmp_jdwp", "JRMP/JDWP/Dubbo魔数", "t3_raw_proto", InterpWhiteBox, "Java RMI(JRMI)、JDWP-Handshake远程调试与Dubbo二进制魔数")
	add(173, 3, "proto_socks_tunnel", "SOCKS/代理隧道特征", "t3_raw_proto", InterpWhiteBox, "SOCKS4/5协商字节流或HTTP CONNECT代理隧道特征")
	add(174, 3, "wire_raw_entropy", "原始流全加密/高熵度", "t3_raw_proto", InterpWhiteBox, "非TLS明文端口上出现接近8bit均匀分布的未知加密/混淆二进制流评分")
	add(175, 3, "proto_port_mismatch", "协议与标准端口失配", "t3_raw_proto", InterpWhiteBox, "识别出的协议魔数与目标常见端口不一致（如80端口跑SSH/JRMP）")
	add(176, 3, "sess_qps_log", "单源高频QPS对数", "t3_attacker_profile", InterpWhiteBox, "单源会话每秒请求速率对数 ln(1+RPS)/ln(501)")
	add(177, 3, "sess_param_fuzz_rate", "同端点高频参数变异率", "t3_attacker_profile", InterpWhiteBox, "单源对同一路由高频变异参数(SQLMap/ffuf/Intruder)Fuzz爆破强度")
	add(178, 3, "sess_multi_vector_atk", "单源跨CWE多向量密度", "t3_attacker_profile", InterpWhiteBox, "同一源会话在时间窗内命中多种不同CWE攻击原语的交叉确认分")
	add(179, 3, "sess_error_storm", "高频4xx/5xx错误风暴", "t3_attacker_profile", InterpWhiteBox, "高频请求耦合高4xx/5xx错误率（区分200-OK前端静态突发与扫描爆破风暴）")
	add(180, 3, "sess_ua_ja_mismatch", "UA与TLS指纹伪造失配", "t3_attacker_profile", InterpWhiteBox, "HTTP声称主流浏览器UA但TLS无GREASE/h2或零静态资源的伪装扫描器特征")
	add(181, 3, "sess_post_mutation_rat", "高频写请求突变占比", "t3_attacker_profile", InterpWhiteBox, "单源会话中高频POST/PUT/DELETE写操作占比（撞库/批量利用/WebShell）")
	add(182, 3, "sess_egress_exfil", "NDR异常外带/驻留流分", "t3_attacker_profile", InterpWhiteBox, "持续高熵大流量外带或异常驻留控制通道特征")
	add(183, 3, "attacker_composite_score", "攻击源综合锁定置信度", "t3_attacker_profile", InterpWhiteBox, "融合高频Fuzz/多向量命中/错误风暴/指纹伪造的实时攻击者锁定分(找出谁在攻击)")

	for i := 0; i < 8; i++ {
		idx := 184 + i
		add(idx, 3, fmt.Sprintf("pkt_iat_rhythm_%d", i), fmt.Sprintf("包序列时序谱#%d", i),
			"t3_pkt_rhythm", InterpGreyBox, "数据包方向×长度分桶二阶转移与IAT自相关正交压缩分量")
	}
	for i := 0; i < 64; i++ {
		idx := 192 + i
		add(idx, 3, fmt.Sprintf("wide_sketch_%d", i), fmt.Sprintf("宽桶全息指纹#%d", i),
			"t3_wide_sketch", InterpOpaque, "64桶高容量多尺度字节/跳字(Skip-gram)/协议帧带符号随机投影")
	}

	return s
}()

// AllDimSpecs returns full metadata for all 256 unified coordinates [0..255].
func AllDimSpecs() [DimPVec4x]DimSpec { return allDimSpecs }

// PayloadDimSpecs returns metadata for Tier 1 [0..63] PVec dimensions (v1 compatible).
func PayloadDimSpecs() [DimPVec]DimSpec {
	var out [DimPVec]DimSpec
	copy(out[:], allDimSpecs[:DimPVec])
	return out
}

// DimSpecsFor returns the DimSpec slice for dim (64, 128, or 256).
func DimSpecsFor(dim int) []DimSpec {
	if dim > DimPVec4x {
		dim = DimPVec4x
	}
	if dim < 0 {
		dim = 0
	}
	out := make([]DimSpec, dim)
	copy(out, allDimSpecs[:dim])
	return out
}

// DimCountSummary reports exact counts of whitebox, greybox, and opaque dimensions
// within the prefix [0..dim).
func DimCountSummary(dim int) (whitebox, greybox, opaque int) {
	if dim > DimPVec4x {
		dim = DimPVec4x
	}
	for i := 0; i < dim; i++ {
		switch allDimSpecs[i].Kind {
		case InterpWhiteBox:
			whitebox++
		case InterpGreyBox:
			greybox++
		case InterpOpaque:
			opaque++
		}
	}
	return
}

// DimExplanation represents a human-interpretable dimension activation or decision contribution.
type DimExplanation struct {
	Index        int              `json:"index"`
	Tier         int              `json:"tier"`
	Name         string           `json:"name"`
	CNName       string           `json:"cn_name"`
	Group        string           `json:"group"`
	Kind         Interpretability `json:"kind"`
	Value        float32          `json:"value"`
	Contribution float32          `json:"contribution,omitempty"`
}

// ExplainSlice returns the top-K active white-box dimensions across rawSlice (len 64, 128, or 256).
func ExplainSlice(rawSlice []float32, topK int) []DimExplanation {
	limit := len(rawSlice)
	if limit > DimPVec4x {
		limit = DimPVec4x
	}
	items := make([]DimExplanation, 0, 32)
	for i := 0; i < limit; i++ {
		sp := allDimSpecs[i]
		if sp.Kind != InterpWhiteBox {
			continue
		}
		val := rawSlice[i]
		if val <= 0.02 {
			continue
		}
		items = append(items, DimExplanation{
			Index:  i,
			Tier:   sp.Tier,
			Name:   sp.Name,
			CNName: sp.CNName,
			Group:  sp.Group,
			Kind:   sp.Kind,
			Value:  val,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Value > items[j].Value
	})
	if topK > 0 && len(items) > topK {
		items = items[:topK]
	}
	return items
}

// ExplainWhiteBox returns the top-K white-box dimensions of PVec (v1 compatible signature).
func (v PVec) ExplainWhiteBox(_ SpaceKind, topK int) []DimExplanation {
	return ExplainSlice(v[:], topK)
}

// ExplainWhiteBox returns the top-K white-box dimensions across both Tier 1 & Tier 2 [0..127].
func (v PVec2x) ExplainWhiteBox(topK int) []DimExplanation {
	return ExplainSlice(v[:], topK)
}

// ExplainWhiteBox returns the top-K white-box dimensions across all three tiers [0..255].
func (v PVec4x) ExplainWhiteBox(topK int) []DimExplanation {
	return ExplainSlice(v[:], topK)
}

// FormatSummary formats the top white-box indicators + grey/opaque energy summary for PVec.
func (v PVec) FormatSummary(_ SpaceKind, topK int) string {
	return formatSliceSummary(v[:], topK)
}

// FormatSummary formats the top white-box indicators across [0..127] for PVec2x.
func (v PVec2x) FormatSummary(topK int) string {
	return formatSliceSummary(v[:], topK)
}

// FormatSummary formats the top white-box indicators across [0..255] for PVec4x.
func (v PVec4x) FormatSummary(topK int) string {
	return formatSliceSummary(v[:], topK)
}

func formatSliceSummary(s []float32, topK int) string {
	exps := ExplainSlice(s, topK)
	var b strings.Builder
	for i, e := range exps {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "[T%d]%s(%s)=%.2f", e.Tier, e.Name, e.CNName, e.Value)
	}
	var greySq, opaqueSq float64
	limit := len(s)
	if limit > DimPVec4x {
		limit = DimPVec4x
	}
	for i := 0; i < limit; i++ {
		switch allDimSpecs[i].Kind {
		case InterpGreyBox:
			greySq += float64(s[i] * s[i])
		case InterpOpaque:
			opaqueSq += float64(s[i] * s[i])
		}
	}
	fmt.Fprintf(&b, " | grey_norm=%.2f, opaque_norm=%.2f", math.Sqrt(greySq), math.Sqrt(opaqueSq))
	return b.String()
}

// ==================== Tier-Local Block Normalization & Cosine Math ====================

// dimIntraBlockWeight assigns fixed intra-block balancing weights so no single sub-group
// drowns out others within the same 64-dim block. Crucially, normalization is performed
// INDEPENDENTLY per 64-dim block ([0..63], [64..127], [128..191], [192..255]), preserving
// exact prefix identity: u4x[:128] == u2x and u2x[:64] == u1x!
func dimIntraBlockWeight(idx int) float32 {
	switch {
	case idx >= 24 && idx < 40:
		return 1.35 // Tier 1 explicit attack primitives
	case idx >= 40 && idx < 48:
		return 0.75 // Tier 1 syntax transition
	case idx >= 48 && idx < 60:
		return 0.75 // Tier 1 opaque N-gram sketch [48..59]
	case idx >= 60 && idx < 64:
		return 1.30 // Tier 1 white-box traffic context & unicode evasion [60..63]
	case idx >= 64 && idx < 88:
		return 1.30 // Tier 2 extended payload sub-primitives, suppressors & disambiguated [64..87]
	case idx >= 88 && idx < 120:
		return 1.25 // Tier 2 HTTP WAF/NDR context & interaction metrics
	case idx >= 120 && idx < 128:
		return 0.70 // Tier 2 HTTP route/schema sketch
	case idx >= 128 && idx < 184:
		return 1.25 // Tier 3 NDR transport/TLS/high-freq attacker attribution metrics
	case idx >= 184 && idx < 192:
		return 0.75 // Tier 3 packet/IAT rhythm
	default:
		return 1.00
	}
}

// TierUnitInto writes the tier-local block-normalized projection of raw (len 64, 128, or 256)
// into dst (same length). Each 64-dimensional block is normalized strictly within itself,
// guaranteeing TierUnit(p4x)[:128] == TierUnit(p2x) and TierUnit(p2x)[:64] == TierUnit(pvec).
func TierUnitInto(dst, raw []float32) {
	n := len(raw)
	for base := 0; base+64 <= n; base += 64 {
		var sumSq float64
		for off := 0; off < 64; off++ {
			idx := base + off
			val := raw[idx] * dimIntraBlockWeight(idx)
			dst[idx] = val
			sumSq += float64(val) * float64(val)
		}
		if sumSq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(sumSq))
			for off := 0; off < 64; off++ {
				dst[base+off] *= inv
			}
		} else {
			for off := 0; off < 64; off++ {
				dst[base+off] = 0
			}
		}
	}
}

// Unit returns the tier-local L2-normalized 64d unit vector for PVec.
func (v PVec) Unit() PVec {
	var out PVec
	TierUnitInto(out[:], v[:])
	return out
}

// Unit returns the tier-local normalized 128d vector for PVec2x (each 64d block has unit norm or 0).
func (v PVec2x) Unit() PVec2x {
	var out PVec2x
	TierUnitInto(out[:], v[:])
	return out
}

// Unit returns the tier-local normalized 256d vector for PVec4x (each 64d block has unit norm or 0).
func (v PVec4x) Unit() PVec4x {
	var out PVec4x
	TierUnitInto(out[:], v[:])
	return out
}

// Cosine computes cosine similarity in [-1, 1] between two PVec vectors.
func Cosine(a, b PVec) float32 {
	ua, ub := a.Unit(), b.Unit()
	return Dot(ua, ub)
}

// Dot computes the standard inner product of two 64d PVec vectors.
func Dot(a, b PVec) float32 {
	var s float32
	for i := 0; i < DimPVec; i++ {
		s += a[i] * b[i]
	}
	return s
}

// DotSlice computes the inner product over the shared prefix of two float32 slices.
func DotSlice(a, b []float32) float32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	var s float32
	for i := 0; i < n; i++ {
		s += a[i] * b[i]
	}
	return s
}

// WeightedActiveCosine computes weighted cosine similarity between tier-unit query uQuery
// and prototype uProto using feature weights fw.
//
// Orthogonal Subspace Invariance: if a higher 64d protocol block (e.g. [64..127] HTTP or
// [128..191] Transport) is all-zero in uQuery (because uQuery was upgraded from a lower-tier
// vector without that context), that absent block is masked out of the denominator so upgraded
// vectors are never penalized by 1/sqrt(numBlocks)!
func WeightedActiveCosine(uQuery, uProto, fw []float32) float32 {
	n := len(uQuery)
	if len(uProto) < n {
		n = len(uProto)
	}
	if len(fw) < n {
		n = len(fw)
	}
	var num, da, db float64
	for base := 0; base+64 <= n; base += 64 {
		// Check if query has signal in this 64d tier block (block 0 is always active unless empty input)
		if base > 0 {
			var qEnergy float32
			for off := 0; off < 64; off++ {
				x := uQuery[base+off]
				qEnergy += x * x
			}
			if qEnergy < 1e-10 {
				continue // Skip uncollected orthogonal protocol tier
			}
		}
		for off := 0; off < 64; off++ {
			i := base + off
			w := float64(fw[i])
			a := float64(uQuery[i])
			b := float64(uProto[i])
			num += w * a * b
			da += w * a * a
			db += w * b * b
		}
	}
	denom := math.Sqrt(da * db)
	if denom < 1e-12 {
		return 0
	}
	return float32(num / denom)
}

// WeightedCosine computes weighted cosine between two 64d unit vectors (v1 compatible).
func WeightedCosine(ua, ub, weights PVec) float32 {
	return WeightedActiveCosine(ua[:], ub[:], weights[:])
}

// ==================== SQ8 Scalar Quantization (64 / 128 / 256) ====================

func quantizeSliceSQ8(dst []int8, src []float32) {
	for i := range dst {
		x := src[i]
		if x > 1 {
			x = 1
		} else if x < -1 {
			x = -1
		}
		dst[i] = int8(math.Round(float64(x * 127.0)))
	}
}

func dequantizeSliceSQ8(dst []float32, src []int8) {
	const inv = 1.0 / 127.0
	for i := range dst {
		dst[i] = float32(src[i]) * inv
	}
}

func (v PVec) QuantizeSQ8() SQ8PVec {
	var q SQ8PVec
	quantizeSliceSQ8(q[:], v[:])
	return q
}

func (q SQ8PVec) Dequantize() PVec {
	var v PVec
	dequantizeSliceSQ8(v[:], q[:])
	return v
}

func (v PVec2x) QuantizeSQ8() SQ8PVec2x {
	var q SQ8PVec2x
	quantizeSliceSQ8(q[:], v[:])
	return q
}

func (q SQ8PVec2x) Dequantize() PVec2x {
	var v PVec2x
	dequantizeSliceSQ8(v[:], q[:])
	return v
}

func (v PVec4x) QuantizeSQ8() SQ8PVec4x {
	var q SQ8PVec4x
	quantizeSliceSQ8(q[:], v[:])
	return q
}

func (q SQ8PVec4x) Dequantize() PVec4x {
	var v PVec4x
	dequantizeSliceSQ8(v[:], q[:])
	return v
}
