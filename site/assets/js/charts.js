/* =============================================================================
   charts.js — Nature-Publication-Grade Vector SVG Figures & Booktabs Tables
   Single source of truth for all verified SecVec v0.2.10 empirical benchmarks.
   Zero external dependencies; theme-aware (CSS variables) & bilingual (EN/ZH).
   ============================================================================= */
(function () {
  "use strict";

  // ---------------------------------------------------------------------------
  // 1. Verified Empirical Benchmark Datasets (v0.2.10 · Ragel Single-Pass + DeepV3 + Oblivious GBDT)
  // ---------------------------------------------------------------------------
  const HOLDOUT_MODELS = [
    { name: "Matryoshka PVec2x (128d V3+GBDT)", badge: "payload.svmodel", tier: "core", classes: 29, train: 144206, evalN: 735, acc: 99.18, macroF1: 99.27, atkF1: 99.87, fpr: "0.00% (0/285)", hardFpr: "0.00% (0/175)", bytes: "367,425 B" },
    { name: "m128.Downgrade(64d · 48 trees)", badge: "0-retrain crop", tier: "64d", classes: 29, train: null, evalN: 735, acc: 97.01, macroF1: 96.68, atkF1: 99.67, fpr: "0.70% (2/285)", hardFpr: "1.14% (2/175)", bytes: "—" },
    { name: "HTTP RequestClass (128d V3+GBDT)", badge: "request.svmodel", tier: "http", classes: 8, train: 24956, evalN: 500, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/420)", hardFpr: "0.00% (Ext 99.22%)", bytes: "74,345 B" },
    { name: "HTTP ResponseClass (128d V3+GBDT)", badge: "response.svmodel", tier: "http", classes: 9, train: 12478, evalN: 250, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/190)", hardFpr: "0.00% (Ext 100%)", bytes: "79,752 B" },
    { name: "HTTP TrafficClass (128d V3+GBDT)", badge: "traffic.svmodel", tier: "http", classes: 8, train: 12478, evalN: 250, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/120)", hardFpr: "0.00% (Ext 100%)", bytes: "75,899 B" },
    { name: "Transport WireClass (256d)", badge: "wire.svmodel", tier: "256d", classes: 9, train: 252, evalN: 84, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/36)", hardFpr: "0.00% (0/36)", bytes: "77,972 B" }
  ];

  const WILD_BENIGN_FPR = [
    { genreEn: "JSON / OpenAPI / Structured", genreZh: "大型 JSON / OpenAPI / 结构化报文", n: 372, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignStructured", noteEn: "Deeply nested REST/GraphQL __typename, JSON-LD & JWTs (0/372 FP)", noteZh: "深层嵌套 REST/GraphQL __typename、JSON-LD 与长 JWT（0/372 零误报）" },
    { genreEn: "Polyglot Source Code (C/Go/TS/Py/SQL)", genreZh: "多语言源码文件 (C/Go/TS/Py/Java/SQL)", n: 430, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignCodeJS", noteEn: "Zero FP on real GitHub source files & system headers (0/430)", noteZh: "真实开源仓库多语言源码与系统头文件零误报（0/430）" },
    { genreEn: "Technical Prose / Search Queries", genreZh: "多语种自然散文 / 搜索词 / 工单", n: 150, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignNaturalText", noteEn: "Zero FP on prose containing SQL/cmd keywords & Lucene OR/AND filters", noteZh: "含 SQL/运维敏感词的自然散文与 Lucene OR/AND 搜索零误报（0/150）" },
    { genreEn: "Admin WAF Rules & Ops Configs", genreZh: "管理面正则 / YARA / 运维配置与日志", n: 70, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignRegexRule/Config", noteEn: "40/40 regex/WAF rules + 30/30 ops logs (0 CWE pollution)", noteZh: "40/40 正则与 WAF 规则 + 30/30 运维配置日志零误报、零 CWE 污染", isRule: true },
    { genreEn: "Route-Isolated External HTTP Benign", genreZh: "外部路由隔离双边 HTTP 良性流", n: 4758, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "TfcNormalUser/API", noteEn: "0/4,758 benign + 0/1,316 4xx/503 biz-error hard negatives", noteZh: "0/4,758 外部未见路由良性流 + 0/1,316 业务报错硬负例零误报", isRule: true },
    { genreEn: "Minified JS Bundles (React/CodeMirror)", genreZh: "前端混淆压缩包 (.min.js 打包产物)", n: 542, fp: 2, fpr: 0.37, spec: 99.63, targetClass: "BenignCodeJS", noteEn: "256B–64KB Webpack/SSR/Prism bundles (0.37%, 2/542)", noteZh: "256B–64KB Webpack/SSR/语法高亮压缩包（0.37%，仅 2/542）" },
    { genreEn: "Security Tech Blogs (Fenced PoCs)", genreZh: "安全技术博客 (含围栏漏洞代码块)", n: 351, fp: 2, fpr: 0.57, spec: 99.43, targetClass: "BenignMarkupDoc", noteEn: "UTF-8-safe fence gating across Markdown/HTML writeups (2/351)", noteZh: "围栏门控 + UTF-8 边界安全聚焦，免疫含 PoC 技术长文（2/351）" },
    { genreEn: "WCP Benign Hard-Negatives (v0.2.10)", genreZh: "WCP 6 大真实 Web 良性分布 (v0.2.10)", n: 588, fp: 4, fpr: 0.68, spec: 99.32, targetClass: "BenignStructured/URI", noteEn: "Cut -87.1% (31/588 -> 4/588): Adobe s_pers/D%3Dc11, CRQS, CSS media, Lucene", noteZh: "重训再降 87.1%（31/588 -> 4/588）：Adobe KV/动态变量、CRQS、CSS 媒体查询零误报", isRule: true },
    { genreEn: "Live Shadow-WAF 60m Soak (v0.2.10)", genreZh: "线上 60 分钟旁路压测良性流量 (v0.2.10)", n: 34000, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "Benign (Live Prod)", noteEn: "0 SecVec FP across 47,431 live reqs (Chrome/1x0 UA & GraphQL __typename fixed)", noteZh: "47,431 次线上请求 SecVec 零误报（Chrome/1x0 UA 与 GraphQL __typename 清零）", isRule: true }
  ];

  const WILD_RECALL_14 = [
    { cls: "AtkSSRF", cwe: "CWE-918", attck: "T1090", n: 74, tp: 74, fn: 0, recall: 100.00, fnr: 0.00, exact: 93.24, group: "core", noteEn: "d[87] URL authority risk + bounded loopback guards (100% rec / 93.24% exact)", noteZh: "独立 d[87] + 严格回环 IP 边界，检出 100% 且精确 CWE 达 93.24%" },
    { cls: "AtkJNDI", cwe: "CWE-917", attck: "T1190", n: 9, tp: 9, fn: 0, recall: 100.00, fnr: 0.00, exact: 100.00, group: "core", noteEn: "Single-slash & obfuscated Log4Shell lookups (WCP 65.45% -> 99.09%, wild 100%)", noteZh: "修复单斜杠与混淆 Log4Shell（WCP 65.45% -> 99.09%，野生双满分）" },
    { cls: "AtkCRLF", cwe: "CWE-113", attck: "T1190", n: 4, tp: 4, fn: 0, recall: 100.00, fnr: 0.00, exact: 100.00, group: "core", noteEn: "d[85] CRLF header split incl. UTF-8 truncation %E5%98%8D (100% exact)", noteZh: "独立 d[85] 覆盖逆序与 UTF-8 截断响应拆分，双满分且免疫 D%3Dc11" },
    { cls: "AtkNoSQLiLDAPi", cwe: "CWE-943", attck: "T1190", n: 8, tp: 8, fn: 0, recall: 100.00, fnr: 0.00, exact: 87.50, group: "core", noteEn: "100% wild recall on MongoDB $ne/$where & LDAP filters; GraphQL __typename clean", noteZh: "野生检出提升至 100%，同时精确放行合法 GraphQL __typename 查询" },
    { cls: "AtkPathTraversal", cwe: "CWE-22", attck: "T1083", n: 481, tp: 480, fn: 1, recall: 99.79, fnr: 0.21, exact: 88.77, group: "core", noteEn: "Double URL, overlong UTF-8, UNC shares + /.ssh/, /.aws/, /.git/*, /config/*.yml", noteZh: "覆盖双编码/超长 UTF-8 + 云凭证/SSH/VCS/YAML 密钥路径探测（99.79%）" },
    { cls: "AtkXSS", cwe: "CWE-79", attck: "T1059.007", n: 442, tp: 437, fn: 5, recall: 98.87, fnr: 1.13, exact: 97.29, group: "core", noteEn: "Word-bounded HTML5 on*= AC trie, DOM sinks & templates (WCP XSS 99.37%)", noteZh: "词边界 HTML5 事件 AC trie + DOM Sink，WCP XSS 达 99.37%（野生 98.87%）" },
    { cls: "AtkSSTI", cwe: "CWE-1336", attck: "T1190", n: 156, tp: 154, fn: 2, recall: 98.72, fnr: 1.28, exact: 96.79, group: "core", noteEn: "98.72% recall & 96.79% exact CWE via V3+GBDT repulsion & reflection gating", noteZh: "V3+对称树排斥消歧后检出 98.72%，精确 CWE 归因高达 96.79%" },
    { cls: "AtkOpenRedirect", cwe: "CWE-601", attck: "T1566.002", n: 80, tp: 77, fn: 3, recall: 96.25, fnr: 3.75, exact: 85.00, group: "core", noteEn: "Word-bounded 29-key =// AC trie + Referer guard (96.25% rec / 85.00% exact)", noteZh: "29 键词边界 =// AC trie + Referer 护栏，精确 CWE 85.00% 且零 mPulse 误报" },
    { cls: "AtkXXE", cwe: "CWE-611", attck: "T1005", n: 50, tp: 45, fn: 5, recall: 90.00, fnr: 10.00, exact: 86.00, group: "core", noteEn: "90.00% wild recall / 94.29% WCP xxe.json across DOCTYPE/ENTITY/XInclude", noteZh: "野生 90.00% / WCP XXE 94.29%，覆盖 DOCTYPE/参数实体/XInclude/UTF-7" },
    { cls: "AtkSQLi", cwe: "CWE-89", attck: "T1190", n: 194, tp: 171, fn: 23, recall: 88.14, fnr: 11.86, exact: 87.63, group: "tail", noteEn: "Orthogonal dim[65] time/ORDER BY + blind SQLi; misses are <=7B bare fuzz words", noteZh: "正交化 dim[65] 与盲注/报错全覆盖，未报项主要为 <=7B 孤立字典词" },
    { cls: "AtkCodeWebShell", cwe: "CWE-94", attck: "T1505.003", n: 40, tp: 34, fn: 6, recall: 85.00, fnr: 15.00, exact: 85.00, group: "tail", noteEn: "Covers PHP/JSP/Node/Python webshells & comment-split eval chains (85% exact)", noteZh: "覆盖 PHP/JSP/Node/Python WebShell 与注释拆分执行链（85.00% 双达标）" },
    { cls: "AtkCMDi", cwe: "CWE-78", attck: "T1059", n: 123, tp: 97, fn: 26, recall: 78.86, fnr: 21.14, exact: 55.28, group: "tail", noteEn: "WCP Shellshock 100% (48/48) & CmdExe 94.00% (+17.2pp); wild misses are <=7B bare cmds", noteZh: "WCP Shellshock 100% / CmdExe 94.00%（+17.2pp），野生余项为极短无上下文词" },
    { cls: "AtkDeserialization", cwe: "CWE-502", attck: "T1190", n: 19, tp: 14, fn: 5, recall: 73.68, fnr: 26.32, exact: 68.42, group: "tail", noteEn: "RSC/Flight, Fastjson/Jackson, .NET, Ruby YAML, case-sensitive gASV + JSON-LD guard", noteZh: "覆盖 RSC/Fastjson/Jackson/.NET/Ruby/大小写敏感 gASV 且免疫 JSON-LD" },
    { cls: "AtkPromptInjection", cwe: "CWE-1427", attck: "T1059", n: 29, tp: 14, fn: 15, recall: 48.28, fnr: 51.72, exact: 31.03, group: "tail", noteEn: "EN/CJK override anchors, ChatML/XML delimiters & tool hijack at 0.00% prose FPR", noteZh: "覆盖中英指令覆盖、ChatML/XML 分隔符与工具劫持（散文 0.00% 误报）" }
  ];

  const TRIAGE_TIERS = [
    { tier: "T4_Critical", gate: "Credibility ≥ 0.90", oodPrec: "99.96% (Live 60m)", fdr: "0.04%", wildPrec: "100.00% (0 FP)", policyEn: "Direct P0 SOC alert; eligible for joint rule/EdgeGuard block", policyZh: "极高确定性：线上 60 分钟实测精准率 99.96%，可联动规则或 EdgeGuard 处置" },
    { tier: "T3_High", gate: "[0.80, 0.90)", oodPrec: "99.90% T3+T4 (10.1K HF)", fdr: "0.10% (HF)", wildPrec: "99.72%", policyEn: "Primary high-confidence triage queue + EdgeGuard high-weight score", policyZh: "主力高可信分诊池：10.1K HF 盲测精确率 99.90%，计入 EdgeGuard 高权重分" },
    { tier: "T2_Review", gate: "[0.55, 0.80) & Atk≥0.60", oodPrec: "68.2% – 78.1%", fdr: "21.9–31.8%", wildPrec: "98.20%", policyEn: "Gray-zone correlation: confirm with HTTP 500 / echo / param loc", policyZh: "灰区复核池：叠加 HTTP 响应状态码/报错回显二次确认，不单独阻断" },
    { tier: "T1_LowNoise / Unknown", gate: "< 0.55 or Open-Set OOD", oodPrec: "Abstains cleanly", fdr: "Silent", wildPrec: "—", policyEn: "Silent telemetry: store 128B SQ8 vector for ClusterAndTag2x / AuditClusters2x", policyZh: "静默遥测与开集拒识池：落盘 128B SQ8 向量供 ClusterAndTag2x 离线聚簇" }
  ];

  // 1 -> 20 Core Scaling on Apple M1 Ultra (16P + 4E = 20 logical cores)
  const CORE_SCALING = [
    { cores: 1, label: "1 Core", qps: 125518, ns: 7967, qpsSpd: 1.00, cleanMB: 90.08, cleanGbps: 0.72, cleanSpd: 1.00, bombMB: 177.46, bombGbps: 1.42, bombSpd: 1.00, floodMB: 86.35, floodGbps: 0.69, floodSpd: 1.00 },
    { cores: 2, label: "2 Cores", qps: 188537, ns: 5304, qpsSpd: 1.97, cleanMB: 182.06, cleanGbps: 1.46, cleanSpd: 2.02, bombMB: 344.10, bombGbps: 2.75, bombSpd: 1.94, floodMB: 170.78, floodGbps: 1.37, floodSpd: 1.98 },
    { cores: 4, label: "4 Cores", qps: 368596, ns: 2713, qpsSpd: 3.85, cleanMB: 357.72, cleanGbps: 2.86, cleanSpd: 3.97, bombMB: 695.96, bombGbps: 5.57, bombSpd: 3.92, floodMB: 337.19, floodGbps: 2.70, floodSpd: 3.90 },
    { cores: 8, label: "8 Cores", qps: 727802, ns: 1374, qpsSpd: 7.59, cleanMB: 705.92, cleanGbps: 5.65, cleanSpd: 7.84, bombMB: 1359.71, bombGbps: 10.88, bombSpd: 7.66, floodMB: 667.17, floodGbps: 5.34, floodSpd: 7.73 },
    { cores: 16, label: "16P Cores", qps: 1352082, ns: 739.6, qpsSpd: 14.11, cleanMB: 1345.40, cleanGbps: 10.76, cleanSpd: 14.94, bombMB: 2528.26, bombGbps: 20.23, bombSpd: 14.25, floodMB: 1288.58, floodGbps: 10.31, floodSpd: 14.92 },
    { cores: 20, label: "20 (16P+4E)", qps: 1340483, ns: 746.0, qpsSpd: 13.99, cleanMB: 1111.73, cleanGbps: 8.89, cleanSpd: 12.34, bombMB: 3412.83, bombGbps: 27.30, bombSpd: 19.23, floodMB: 1040.34, floodGbps: 8.32, floodSpd: 12.05 }
  ];

  const SINGLE_CORE_OPS = [
    { op: "EdgeGuardShortCircuitDDoS", descEn: "Quarantined DDoS IP instant cutoff", descZh: "已隔离 DDoS 攻击源零分配极速短路", m1Lat: "42.73 ns", m1Tput: "23.40M QPS/core", xeonLat: "111.5 ns", xeonTput: "8.97M QPS/core", alloc: "0 B/op · 0 allocs/op", nsVal: 0.043, zeroAlloc: true },
    { op: "CascadeFunnelFastScalar", descEn: "Clean numeric / UUID / hex scalar gate (0 CGO)", descZh: "纯数字 / UUID / Hex 标量零 CGO 快速门控", m1Lat: "0.96 µs", m1Tput: "1.04M QPS/core", xeonLat: "1.17 µs", xeonTput: "852k QPS/core", alloc: "896 B · 2 allocs", nsVal: 0.96, zeroAlloc: false },
    { op: "Predict2xFastZeroAlloc", descEn: "29-cls DeepV3 + 56×D5 Oblivious GBDT + 304 protos", descZh: "29 类 DeepV3 + 56×D5 无分支对称树 + 304 质心 (C99 NEON/AVX2)", m1Lat: "4.50 µs", m1Tput: "222k QPS/core", xeonLat: "3.52 µs", xeonTput: "284k QPS/core", alloc: "0 B/op · 0 allocs/op", nsVal: 3.52, zeroAlloc: true },
    { op: "EmbedPVec2x128", descEn: "v0.2.10 single-pass merged Ragel 128d embedding", descZh: "v0.2.10 单遍合并 Ragel 状态机 128d 向量化", m1Lat: "5.93 µs", m1Tput: "169k QPS/core", xeonLat: "9.80 µs*", xeonTput: "102k QPS/c*", alloc: "0 allocs/op", nsVal: 5.93, zeroAlloc: true },
    { op: "Predict2xRichExplain", descEn: "Full TopK + whitebox TopDrivers + CN brief", descZh: "全量 TopK + 白盒贡献因子 TopDrivers + 中文解释", m1Lat: "7.46 µs", m1Tput: "134k QPS/core", xeonLat: "9.80 µs", xeonTput: "102k QPS/core", alloc: "2,080 B · 18 allocs", nsVal: 7.46, zeroAlloc: false },
    { op: "Short512EmbedAndPredictFast", descEn: "End-to-end Ragel single-pass + V3+GBDT hybrid", descZh: "端到端 Ragel 单遍向量化 + V3+对称树零分配推理", m1Lat: "7.97 µs", m1Tput: "125.5k QPS/core", xeonLat: "8.47 µs", xeonTput: "118k QPS/core", alloc: "0 allocs/op", nsVal: 7.97, zeroAlloc: true },
    { op: "DissectHTTPFlow2x128", descEn: "Single-pass HTTP parser + individual cookie dissection", descZh: "单遍 HTTP 零拷贝拆解 + 独立 Cookie/zlib 解析（7 allocs）", m1Lat: "9.71 µs", m1Tput: "103k flows/s", xeonLat: "10.67 µs", xeonTput: "93.7k flows/s", alloc: "7.69 KB · 7 allocs", nsVal: 9.71, zeroAlloc: false },
    { op: "AnalyzeHTTPFullFlow", descEn: "Full HTTP params + Req/Resp/Traffic 3-model triage", descZh: "HTTP 全参数精判 + Req/Resp/Traffic 三模型联合归因", m1Lat: "57.77 µs", m1Tput: "17.3k flows/s", xeonLat: "56.63 µs", xeonTput: "17.7k flows/s", alloc: "20.5 KB · 95 allocs", nsVal: 56.63, zeroAlloc: false },
    { op: "Streaming64KDenseAttackTopN", descEn: "64KB high-density exploit bomb Top-3 early bailout (20c)", descZh: "64KB 高密攻击炸弹 L1d 流式扫描 Top-3 饱和早退 (20c)", m1Lat: "19.2 µs*", m1Tput: "3.41 GB/s (27.3G)", xeonLat: "1,186 µs", xeonTput: "55.3 MB/s (2c 703M)", alloc: "1,802 B · 1 alloc", nsVal: 19.2, zeroAlloc: false },
    { op: "Streaming64KClean", descEn: "64KB production .min.js zero-truncation scan (20c)", descZh: "64KB 生产级 .min.js 零截断流式全扫 + 体裁推理 (20c)", m1Lat: "59.0 µs*", m1Tput: "1.11 GB/s (8.89G)", xeonLat: "1,601 µs", xeonTput: "40.9 MB/s (2c 547M)", alloc: "0 allocs/op", nsVal: 59.0, zeroAlloc: true }
  ];

  const DIM_TIERS = [
    { tier: "PVec (Vec64)", range: "[0..23]", kind: "whitebox (24d)", sq8: "64 B", descEn: "Byte morphology, Shannon entropy, bracket/quote balance, encoding depth (%XX/\\u/&#/Base64)", descZh: "字节形态统计、香农熵、括号/引号对称度、多层编码深度 (%XX/\\u/&#/Base64)" },
    { tier: "PVec (Vec64)", range: "[24..39]", kind: "whitebox (16d)", sq8: "64 B", descEn: "16 core attack-family operator-chain depths (SQLi/XSS/CMDi/LFI/SSTI/SSRF/Deser/JNDI/XXE/...)", descZh: "16 大核心攻击家族 Ragel 算子链推进深度 (SQLi/XSS/CMDi/LFI/SSTI/SSRF/反序列化/JNDI 等)" },
    { tier: "PVec (Vec64)", range: "[40..47]", kind: "greybox (8d)", sq8: "64 B", descEn: "8×36 Paley Hadamard orthogonal projection of 12×12 operator transition bigrams", descZh: "12×12 语法算子状态转移矩阵的 8×36 Paley Hadamard 正交频谱投影" },
    { tier: "PVec (Vec64)", range: "[48..59]", kind: "opaque (12d)", sq8: "64 B", descEn: "Signed 3/4-gram feature-hashing sketch for zero-day & clustering similarity", descZh: "带符号 3/4-gram 局部字符哈希全息指纹（支撑未知变种聚类相似性）" },
    { tier: "PVec (Vec64)", range: "[60..63]", kind: "whitebox (4d)", sq8: "64 B", descEn: "Reclaimed traffic & evasion context: crawler_bot, recon_scanner, suppress_config_sys, evasion_unicode_split", descZh: "回收 4 维白盒流量与规避语境：爬虫白名单、扫描器探测、系统配置抑制、Unicode 分割绕过" },
    { tier: "PVec2x (128d)", range: "[64..75]", kind: "whitebox (12d)", sq8: "128 B", descEn: "Fine-grained exploit sub-primitives (UNION/time-blind/error SQLi, DOM/event XSS, Fastjson/Pickle)", descZh: "细分漏洞子原语（联合/时间盲注/报错 SQLi、事件/DOM XSS、Fastjson/PHP/Pickle 反序列化）" },
    { tier: "PVec2x (128d)", range: "[76..87]", kind: "whitebox (12d)", sq8: "128 B", descEn: "6 benign suppressors [76..81] + cross confirm [82..83] + dedicated OpenRedirect/CRLF/JWT/URL-Risk [84..87]", descZh: "6 维良性抑制器 [76..81] + 交叉确认锚 [82..83] + 专用 OpenRedirect/CRLF/JWT/URL 权威风险 [84..87]" },
    { tier: "PVec2x (128d)", range: "[88..127]", kind: "whitebox+sketch", sq8: "128 B", descEn: "HTTP bilateral context [88..119] (32d whitebox) + 8d route/header structural sketch [120..127]", descZh: "HTTP 双向交互上下文 [88..119]（32 维白盒）+ 8 维路由/头结构指纹 [120..127]" },
    { tier: "PVec4x (256d)", range: "[128..191]", kind: "whitebox+grey", sq8: "256 B", descEn: "L4 TCP micro-fragmentation, Slowloris, TLS/JA3/DGA entropy, C2 beacon jitter, NDR high-freq fuzzer", descZh: "L4 TCP 微小分片绕过、慢速连接、TLS 指纹与 DGA 熵、C2 心跳周期抖动、NDR 高频爆破源锁定" },
    { tier: "PVec4x (256d)", range: "[192..255]", kind: "opaque (64d)", sq8: "256 B", descEn: "High-capacity multi-scale skip-gram orthogonal sketch for low-collision family clustering", descZh: "64 维高容量多尺度跳字正交全息 Sketch（大规模未知攻击家族低碰撞无监督聚类）" }
  ];

  // ---------------------------------------------------------------------------
  // 2. Bilingual Chart Labels & Theme Token Helpers
  // ---------------------------------------------------------------------------
  const STR = {
    en: {
      p1TitleA: "Single-Pass Merged Ragel + Matryoshka Pipeline (Teddy SIMD + Glushkov MVS + C99 DeepV3 + Oblivious GBDT)",
      p1TitleB: "Four-Dimension Benchmark Results (144K DS-Cyber Corpus · WCP 2025–2026 · Wild 94.7% · 60m Live 99.96%)",
      fig2PanelA: "6 Model Configurations · Built-in Holdout Macro-F1 (99.18% Acc · 0.00% FPR)",
      fig2PanelB: "Complex Benign Specificity (wild_holdout 0.22% · WCP -87.1% · Live 0.000%)",
      fig3PanelA: "Wild Threat Recall vs FNR by Family (wild_holdout · N = 1,709 · 94.68%)",
      fig3PanelB: "WCP 2025–2026 (Log4Shell 99.1% / Shellshock 100%) · Ext HTTP Flows · 5–48KB Needles",
      fig4PanelA_qps: "Short-Payload End-to-End Throughput Scaling (1 → 20 Cores · 0 allocs/op)",
      fig4PanelA_gbps: "64KB Document Streaming Bandwidth Scaling (1 → 20 Cores · up to 27.3 Gbps)",
      fig4PanelB: "Single-Core Operation Latency Ladder (Apple M1 Ultra v0.2.10 & x86_64 AVX2+FMA)",
      fig5PanelA: "Algorithmic Ablation: Twin gateDB (36.9×), DissectHTTP (3.0×) & C99 V3+GBDT",
      fig5PanelB: "EdgeGuard Anti-DDoS Bomb Quarantine (244× CPU Drop · ~320 KB Fixed RAM)"
    },
    zh: {
      p1TitleA: "单遍合并 Ragel 线速安全套娃管线（Fat Teddy SIMD + Glushkov MVS + C99 DeepV3 + 无分支对称树）",
      p1TitleB: "四维防过拟合基准评测（14.4 万精标向量 · WCP 2025–2026 · 野生 94.7% · 线上 60m 精准率 99.96%）",
      fig2PanelA: "6 项模型配置 · 内置 Holdout Macro-F1（99.18% 精度 · 0.00% 误报率）",
      fig2PanelB: "复杂负样本特异度（wild_holdout 0.22% · WCP 重训再降 87.1% · 线上 0.000%）",
      fig3PanelA: "wild_holdout 14 个攻击家族检出率 vs 漏报率（N = 1,709 · 总检出 94.68%）",
      fig3PanelB: "WCP 2025–2026（Log4Shell 99.1% / Shellshock 100%）· 外部双边流 · 5–48KB 定位",
      fig4PanelA_qps: "短载荷端到端向量化+推理多核吞吐扩展（1 → 20 核 · 0 allocs/op）",
      fig4PanelA_gbps: "64KB 超长文档/代码流式扫描多核线速带宽（1 → 20 核 · 最高 27.3 Gbps）",
      fig4PanelB: "单核核心操作延迟阶梯对比（Apple M1 Ultra v0.2.10 与 x86_64 AVX2+FMA）",
      fig5PanelA: "底层算法消融：双生 gateDB（36.9×）、DissectHTTP（3.0×）与 C99 V3+对称树",
      fig5PanelB: "EdgeGuard 边缘防 DDoS 炸弹自检隔离（单核成本骤降 244× · 固定 ~320 KB 内存）"
    }
  };

  function lang() {
    return document.documentElement.getAttribute("data-lang") === "zh" ? "zh" : "en";
  }
  function t(k) {
    const l = lang();
    return (STR[l] && STR[l][k]) || STR.en[k] || k;
  }
  function fmtInt(n) {
    return Number(n).toLocaleString("en-US");
  }
  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  // Tooltip controller
  let tipEl = null;
  function ensureTip() {
    if (!tipEl) {
      tipEl = document.getElementById("chart-tooltip");
      if (!tipEl) {
        tipEl = document.createElement("div");
        tipEl.id = "chart-tooltip";
        tipEl.className = "chart-tooltip";
        document.body.appendChild(tipEl);
      }
    }
    return tipEl;
  }
  function showTip(evt, title, rows) {
    const el = ensureTip();
    let html = '<div class="tip-title">' + title + "</div>";
    for (const r of rows) {
      html += '<div class="tip-row"><span>' + r[0] + "</span><b>" + r[1] + "</b></div>";
    }
    el.innerHTML = html;
    el.classList.add("visible");
    moveTip(evt);
  }
  function moveTip(evt) {
    if (!tipEl) return;
    const pad = 14;
    const rect = tipEl.getBoundingClientRect();
    let x = evt.clientX + pad;
    let y = evt.clientY + pad;
    if (x + rect.width > window.innerWidth - 12) x = evt.clientX - rect.width - pad;
    if (y + rect.height > window.innerHeight - 12) y = evt.clientY - rect.height - pad;
    tipEl.style.left = Math.max(8, x) + "px";
    tipEl.style.top = Math.max(8, y) + "px";
  }
  function hideTip() {
    if (tipEl) tipEl.classList.remove("visible");
  }
  function bindInteractive(root, map) {
    root.querySelectorAll("[data-tip-id]").forEach(function (el) {
      const key = el.getAttribute("data-tip-id");
      const data = map[key];
      if (!data) return;
      el.addEventListener("mouseenter", function (e) { showTip(e, data.title, data.rows); });
      el.addEventListener("mousemove", moveTip);
      el.addEventListener("mouseleave", hideTip);
    });
  }

  // ---------------------------------------------------------------------------
  // 3. FIGURE 1: System Architecture & Matryoshka Subspace Schematic
  // ---------------------------------------------------------------------------
  function renderFigArch() {
    const el = document.getElementById("fig-arch");
    if (!el) return;
    const isZh = lang() === "zh";
    const C = {
      ink: cssVar("--ink"), ink2: cssVar("--ink-2"), ink3: cssVar("--ink-3"),
      rule: cssVar("--rule-mid"), light: cssVar("--rule-light"),
      paper: cssVar("--paper-card"), alt: cssVar("--paper-alt"),
      crimson: cssVar("--crimson"), cSoft: cssVar("--crimson-soft"),
      blue: cssVar("--cerulean"), bSoft: cssVar("--cerulean-soft"),
      teal: cssVar("--teal"), tSoft: cssVar("--teal-soft"),
      ochre: cssVar("--ochre"), oSoft: cssVar("--ochre-soft")
    };

    el.innerHTML = `
<svg viewBox="0 0 1000 390" role="img" aria-label="SecVec Matryoshka Security Vector Pipeline and Verification Protocol">
  <defs>
    <marker id="sv-arr" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="${C.ink2}"/>
    </marker>
    <marker id="sv-arr-red" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="${C.crimson}"/>
    </marker>
  </defs>

  <text x="4" y="16" class="svg-panel-label">a</text>
  <text x="24" y="16" class="svg-title">${t("p1TitleA")}</text>

  <!-- Col 1: Multi-Layer Traffic Inputs -->
  <rect x="8" y="32" width="166" height="58" rx="3" fill="${C.alt}" stroke="${C.rule}" stroke-width="1"/>
  <text x="18" y="50" class="svg-axis-label">${isZh ? "L7 参数与长文档 (64KB+)" : "L7 Payloads & 64KB+ Docs"}</text>
  <text x="18" y="65" class="svg-tick">Query · JSON · .min.js · Code</text>
  <text x="18" y="79" class="svg-tick">Markdown · Regex · Logs</text>

  <rect x="8" y="102" width="166" height="58" rx="3" fill="${C.alt}" stroke="${C.blue}" stroke-width="1"/>
  <text x="18" y="120" class="svg-axis-label" style="fill:${C.blue}">${isZh ? "HTTP 双向报文上下文" : "HTTP Bilateral Dialog"}</text>
  <text x="18" y="135" class="svg-tick">Method/Path · Headers/UA</text>
  <text x="18" y="149" class="svg-tick">Resp Status · SQL/uid= Echo</text>

  <rect x="8" y="172" width="166" height="48" rx="3" fill="${C.alt}" stroke="${C.rule}" stroke-width="1"/>
  <text x="18" y="190" class="svg-axis-label">${isZh ? "L4 / TLS / 会话时序流" : "L4 / TLS / Session Wire"}</text>
  <text x="18" y="206" class="svg-tick">TCP Frag · JA3/SNI · IAT · DNS</text>

  <!-- Col 2: L1d Segmenter & Single-Pass minirehs Engine -->
  <rect x="202" y="32" width="212" height="188" rx="3" fill="${C.cSoft}" stroke="${C.crimson}" stroke-width="1.3"/>
  <text x="214" y="51" class="svg-axis-label" style="fill:${C.crimson}">${isZh ? "单遍 SIMD + 位并行提取核" : "Single-Pass SIMD + MVS Core"}</text>
  <line x1="214" y1="58" x2="402" y2="58" stroke="${C.crimson}" stroke-opacity="0.28" stroke-width="1"/>

  <rect x="214" y="66" width="188" height="42" rx="2" fill="${C.paper}" stroke="${C.rule}" stroke-width="0.9"/>
  <text x="222" y="82" class="svg-val">${isZh ? "32 KiB L1d 流式分段 + 懒解码" : "32 KiB L1d Chunker & Lazy LUT"}</text>
  <text x="222" y="97" class="svg-sub">Fence mask · 0-CGO numeric/UUID</text>

  <rect x="214" y="116" width="188" height="46" rx="2" fill="${C.paper}" stroke="${C.rule}" stroke-width="0.9"/>
  <text x="222" y="132" class="svg-val">16-Bucket Teddy + gateDB</text>
  <text x="222" y="147" class="svg-sub">NumAlwaysOn==0 · 36.9× anti-flood</text>

  <rect x="214" y="170" width="188" height="40" rx="2" fill="${C.paper}" stroke="${C.rule}" stroke-width="0.9"/>
  <text x="222" y="185" class="svg-val">Glushkov MVS + Ragel CSR</text>
  <text x="222" y="199" class="svg-sub">46+ chains · 12×12 Paley spectrum</text>

  <!-- Col 3: Nested Matryoshka Vector Hierarchy -->
  <rect x="442" y="32" width="286" height="188" rx="3" fill="${C.paper}" stroke="${C.ink}" stroke-width="1.3"/>
  <text x="454" y="51" class="svg-axis-label">${isZh ? "三层前缀恒等套娃向量空间" : "Prefix-Identical Matryoshka Space"}</text>
  <text x="718" y="51" text-anchor="end" class="svg-tick" style="fill:${C.teal};font-weight:700">p4x.To2x() == p2x</text>

  <!-- Outer 256d box -->
  <rect x="454" y="62" width="262" height="146" rx="3" fill="${C.alt}" stroke="${C.rule}" stroke-width="1.1"/>
  <text x="464" y="79" class="svg-val">PVec4x (256d · 256B SQ8)</text>
  <text x="706" y="79" text-anchor="end" class="svg-sub">[128..255] L4/TLS/NDR + 64d Sketch</text>

  <!-- Mid 128d box -->
  <rect x="464" y="88" width="242" height="110" rx="2.5" fill="${C.bSoft}" stroke="${C.blue}" stroke-width="1.2"/>
  <text x="474" y="105" class="svg-val" style="fill:${C.blue}">PVec2x (128d · 78.1% White-Box)</text>
  <text x="698" y="105" text-anchor="end" class="svg-sub">[64..127] Supp + Sub-Prim + HTTP</text>

  <!-- Inner 64d box -->
  <rect x="474" y="114" width="222" height="74" rx="2" fill="${C.tSoft}" stroke="${C.teal}" stroke-width="1.3"/>
  <text x="484" y="133" class="svg-val" style="fill:${C.teal}">PVec / Vec64 (64d · 68.8% WB)</text>
  <text x="484" y="150" class="svg-tick">[0..39,60..63] 44d WB + Crawler/Recon</text>
  <text x="484" y="166" class="svg-tick">[40..59] 8d Paley + 12d N-gram</text>

  <!-- Col 4: Non-Blocking Triage, EdgeGuard & Clustering -->
  <rect x="756" y="32" width="236" height="86" rx="3" fill="${C.tSoft}" stroke="${C.teal}" stroke-width="1.2"/>
  <text x="768" y="51" class="svg-axis-label" style="fill:${C.teal}">${isZh ? "C99 V3 + 无分支对称树 (0 alloc)" : "C99 V3 + Oblivious GBDT (0 alloc)"}</text>
  <text x="768" y="68" class="svg-tick">659.6 KB (5 models) · 4.50 µs NEON / 3.52 µs AVX2</text>
  <text x="768" y="84" class="svg-tick">63+1 Cls · DCN-v2 + 56×D5 Trees</text>
  <text x="768" y="100" class="svg-tick">241 Adaptive Centers · NP Calibrated</text>

  <rect x="756" y="130" width="236" height="90" rx="3" fill="${C.paper}" stroke="${C.crimson}" stroke-width="1.1"/>
  <text x="768" y="149" class="svg-axis-label" style="fill:${C.crimson}">${isZh ? "EdgeGuard 隔离 & 聚类自演进" : "EdgeGuard & Self-Evolution"}</text>
  <text x="768" y="166" class="svg-tick">64-shard × 4-way (~320 KB RAM)</text>
  <text x="768" y="182" class="svg-tick">Bomb cutoff: 42.7 ns M1 / 111.5 ns x86</text>
  <text x="768" y="198" class="svg-tick">&lt;1 ms Learn + Coreset 1M SOP</text>

  <!-- Arrows -->
  <line x1="174" y1="61" x2="200" y2="61" stroke="${C.crimson}" stroke-width="1.3" marker-end="url(#sv-arr-red)"/>
  <line x1="174" y1="131" x2="200" y2="131" stroke="${C.ink2}" stroke-width="1.2" marker-end="url(#sv-arr)"/>
  <line x1="174" y1="196" x2="200" y2="196" stroke="${C.ink2}" stroke-width="1.2" marker-end="url(#sv-arr)"/>
  <line x1="414" y1="126" x2="440" y2="126" stroke="${C.crimson}" stroke-width="1.3" marker-end="url(#sv-arr-red)"/>
  <line x1="728" y1="78" x2="754" y2="78" stroke="${C.ink2}" stroke-width="1.2" marker-end="url(#sv-arr)"/>
  <line x1="728" y1="172" x2="754" y2="172" stroke="${C.crimson}" stroke-width="1.3" marker-end="url(#sv-arr-red)"/>

  <!-- Divider -->
  <line x1="4" y1="240" x2="996" y2="240" stroke="${C.light}" stroke-width="1" stroke-dasharray="4 3"/>

  <!-- Panel b: 4 Verification Dimensions -->
  <text x="4" y="262" class="svg-panel-label">b</text>
  <text x="24" y="262" class="svg-title">${t("p1TitleB")}</text>

  <rect x="8" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.teal}" stroke-width="1.1"/>
  <text x="18" y="298" class="svg-val" style="fill:${C.teal}">D1 · ${isZh ? "14.4 万精标语料与双 Holdout" : "144K Clean Corpus & Holdout"}</text>
  <text x="18" y="316" class="svg-tick">63+1 cls · 144,206 payload + 7.3K cal</text>
  <text x="18" y="332" class="svg-tick">0.00% Benign &amp; Hard-Neg FPR</text>
  <text x="18" y="350" class="svg-sub">${isZh ? "128d Acc 99.18% · Atk F1 0.9987" : "128d Acc 99.18% · Atk F1 0.9987"}</text>

  <rect x="258" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.crimson}" stroke-width="1.1"/>
  <text x="268" y="298" class="svg-val" style="fill:${C.crimson}">D2 · ${isZh ? "WCP 压降 + 野生 0.22% + 线上 0 FP" : "WCP -87% · Wild 0.22% · Live 0 FP"}</text>
  <text x="268" y="316" class="svg-tick">WCP 9.18%→2.50% (-87.1% retrain)</text>
  <text x="268" y="332" class="svg-tick">wild 0.22% · 60m Live 0.000% FP</text>
  <text x="268" y="350" class="svg-sub">${isZh ? "源码/散文/JSON 0.00% · 32/32 反夹带" : "code/prose/JSON 0.00% · 32/32 anti-smug"}</text>

  <rect x="508" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.blue}" stroke-width="1.1"/>
  <text x="518" y="298" class="svg-val" style="fill:${C.blue}">D3 · ${isZh ? "WCP 93.7% · Log4Shell 99.1%" : "WCP 93.7% · Log4Shell 99.1%"}</text>
  <text x="518" y="316" class="svg-tick">wild 94.68% · Exact CWE 87.89%</text>
  <text x="518" y="332" class="svg-tick">Shellshock 100% · CmdExe 94.0%</text>
  <text x="518" y="350" class="svg-sub">${isZh ? "5–48KB 定位 98.0% · 线上精准 99.96%" : "5–48KB 98.0% · Live Prec 99.96%"}</text>

  <rect x="758" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.ochre}" stroke-width="1.1"/>
  <text x="768" y="298" class="svg-val" style="fill:${C.ochre}">D4 · ${isZh ? "单遍 Ragel · 27.3 Gbps 扩展" : "Single-Pass Ragel · 27.3 Gbps"}</text>
  <text x="768" y="316" class="svg-tick">5.93 µs embed · 4.50 µs infer (0 alloc)</text>
  <text x="768" y="332" class="svg-tick">9.71 µs DissectHTTP · 27.3G 64KB</text>
  <text x="768" y="350" class="svg-sub">${isZh ? "42.7ns 短路 · 72.3 MB/s 32KB · -race" : "42.7ns cutoff · 72.3 MB/s 32KB · -race"}</text>
</svg>`;
  }

  // ---------------------------------------------------------------------------
  // 4. FIGURE 2: 8-Model Holdout Accuracy & Wild Benign FPR Audit
  // ---------------------------------------------------------------------------
  function renderFigFPR() {
    const el = document.getElementById("fig-fpr");
    if (!el) return;
    const isZh = lang() === "zh";
    const C = {
      ink: cssVar("--ink"), ink2: cssVar("--ink-2"), ink3: cssVar("--ink-3"),
      rule: cssVar("--rule-mid"), light: cssVar("--rule-light"), faint: cssVar("--rule-faint"),
      crimson: cssVar("--crimson"), blue: cssVar("--cerulean"), teal: cssVar("--teal"),
      indigo: cssVar("--indigo"), ochre: cssVar("--ochre"), paper: cssVar("--paper-card"), alt: cssVar("--paper-alt")
    };

    const tips = {};
    const topM = 40, rowH = 34;
    const bRowH = 26;
    const h = Math.max(336, topM + WILD_BENIGN_FPR.length * bRowH + 86);

    // Panel a: 6 Full-Stack Models Macro-F1 (95% - 100% zoomed scientific axis)
    const pALeft = 178, pAW = 236;
    const scaleA = function (v) { return pALeft + ((Math.max(95, v) - 95) / 5) * pAW; };
    let out = `<text x="4" y="16" class="svg-panel-label">a</text>`;
    out += `<text x="22" y="16" class="svg-title">${t("fig2PanelA")}</text>`;

    for (const tk of [95, 96, 97, 98, 99, 100]) {
      const x = scaleA(tk);
      out += `<line x1="${x.toFixed(1)}" y1="${topM - 4}" x2="${x.toFixed(1)}" y2="${topM + HOLDOUT_MODELS.length * rowH + 2}" stroke="${tk === 100 ? C.rule : C.faint}" stroke-width="0.9"/>`;
      out += `<text x="${x.toFixed(1)}" y="${topM + HOLDOUT_MODELS.length * rowH + 16}" text-anchor="middle" class="svg-tick">${tk}%</text>`;
    }
    out += `<line x1="${pALeft}" y1="${topM + HOLDOUT_MODELS.length * rowH + 2}" x2="${pALeft + pAW}" y2="${topM + HOLDOUT_MODELS.length * rowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;
    out += `<line x1="${pALeft}" y1="${topM - 4}" x2="${pALeft}" y2="${topM + HOLDOUT_MODELS.length * rowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;

    HOLDOUT_MODELS.forEach(function (d, i) {
      const y = topM + i * rowH + rowH / 2;
      const x1 = scaleA(d.macroF1);
      const col = d.tier === "core" ? C.crimson : d.tier === "256d" ? C.teal : d.tier === "http" ? C.blue : C.indigo;
      const tipId = "f2m_" + i;
      tips[tipId] = {
        title: d.name,
        rows: [
          [isZh ? "分类数 / 盲测集" : "Classes / Holdout", d.classes + " / N=" + d.evalN],
          ["Macro-F1 / Acc", d.macroF1.toFixed(2) + "% / " + d.acc.toFixed(2) + "%"],
          ["Benign FPR", d.fpr],
          ["Hard-Neg FPR", d.hardFpr],
          [isZh ? "模型体积" : "Artifact Size", d.bytes]
        ]
      };
      out += `<g class="svg-interactive" data-tip-id="${tipId}">`;
      out += `<rect class="hover-bg" x="4" y="${(y - rowH / 2).toFixed(1)}" width="484" height="${rowH}" fill="transparent"/>`;
      out += `<text x="${pALeft - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="svg-row-label">${d.name.replace(/ \(.*\)/, "")}</text>`;
      out += `<rect x="${pALeft}" y="${(y - 5).toFixed(1)}" width="${(x1 - pALeft).toFixed(1)}" height="10" rx="1.5" fill="${col}" fill-opacity="0.84"/>`;
      out += `<text x="${(pALeft + pAW + 8).toFixed(1)}" y="${(y + 3.5).toFixed(1)}" class="svg-tick" style="fill:${col};font-weight:700">${d.macroF1.toFixed(2)}%</text>`;
      out += `</g>`;
    });

    // Panel b: Unseen Benign Specificity (98% - 100%) + Anti-Smuggling Banner
    const pBLeft = 696, pBW = 210;
    const scaleB = function (v) { return pBLeft + ((Math.max(98, v) - 98) / 2) * pBW; };
    out += `<line x1="500" y1="8" x2="500" y2="${h - 8}" stroke="${C.light}" stroke-width="1"/>`;
    out += `<text x="514" y="16" class="svg-panel-label">b</text>`;
    out += `<text x="532" y="16" class="svg-title">${t("fig2PanelB")}</text>`;

    for (const tk of [98.0, 98.5, 99.0, 99.5, 100.0]) {
      const x = scaleB(tk);
      out += `<line x1="${x.toFixed(1)}" y1="${topM - 4}" x2="${x.toFixed(1)}" y2="${topM + WILD_BENIGN_FPR.length * bRowH + 2}" stroke="${tk === 100 ? C.rule : C.faint}" stroke-width="0.9"/>`;
      out += `<text x="${x.toFixed(1)}" y="${topM + WILD_BENIGN_FPR.length * bRowH + 16}" text-anchor="middle" class="svg-tick">${tk.toFixed(1)}%</text>`;
    }
    out += `<line x1="${pBLeft}" y1="${topM + WILD_BENIGN_FPR.length * bRowH + 2}" x2="${pBLeft + pBW}" y2="${topM + WILD_BENIGN_FPR.length * bRowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;
    out += `<line x1="${pBLeft}" y1="${topM - 4}" x2="${pBLeft}" y2="${topM + WILD_BENIGN_FPR.length * bRowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;

    WILD_BENIGN_FPR.forEach(function (d, i) {
      const y = topM + i * bRowH + bRowH / 2;
      const x1 = scaleB(d.spec);
      const col = d.fp === 0 ? C.teal : d.fpr < 0.6 ? C.blue : C.ochre;
      const tipId = "f2w_" + i;
      const label = isZh ? d.genreZh.split(" (")[0] : d.genreEn.split(" (")[0];
      tips[tipId] = {
        title: isZh ? d.genreZh : d.genreEn,
        rows: [
          [isZh ? "盲测样本数" : "Unseen Samples", fmtInt(d.n)],
          [isZh ? "误报数 / 误报率 (FPR)" : "False Positives / FPR", d.fp + " / " + fmtInt(d.n) + " (" + d.fpr.toFixed(2) + "%)"],
          [isZh ? "特异度 (1−FPR)" : "Specificity (1−FPR)", d.spec.toFixed(2) + "%"],
          [isZh ? "归入无 CWE 类" : "No-CWE Anchor", d.targetClass]
        ]
      };
      out += `<g class="svg-interactive" data-tip-id="${tipId}">`;
      out += `<rect class="hover-bg" x="508" y="${(y - bRowH / 2).toFixed(1)}" width="488" height="${bRowH}" fill="transparent"/>`;
      out += `<text x="${pBLeft - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="svg-row-label">${label}</text>`;
      out += `<line x1="${pBLeft}" y1="${y.toFixed(1)}" x2="${x1.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${col}" stroke-width="4" stroke-opacity="0.35" stroke-linecap="round"/>`;
      out += `<circle cx="${x1.toFixed(1)}" cy="${y.toFixed(1)}" r="4" fill="${col}" stroke="${C.paper}" stroke-width="1"/>`;
      out += `<text x="${(pBLeft + pBW + 8).toFixed(1)}" y="${(y + 3.5).toFixed(1)}" class="svg-tick" style="fill:${col};font-weight:700">${d.fpr.toFixed(2)}% <tspan fill="${C.ink3}" font-weight="400">(${d.fp}/${d.n})</tspan></text>`;
      out += `</g>`;
    });

    // Summary Anti-Smuggling Banner under Panel b
    const by = topM + WILD_BENIGN_FPR.length * bRowH + 28;
    out += `<rect x="514" y="${by}" width="478" height="44" rx="3" fill="${C.alt}" stroke="${C.crimson}" stroke-width="1"/>`;
    out += `<text x="526" y="${by + 17}" class="svg-val" style="fill:${C.crimson}">${isZh ? "wild_holdout 0.22% FPR (源码/散文/JSON 0.00%) · 外部双边流 0.00% · 反夹带 32/32" : "wild_holdout 0.22% FPR (code/prose/JSON 0%) · Ext Flows 0.00% · 32/32 Anti-Smug"}</text>`;
    out += `<text x="526" y="${by + 33}" class="svg-sub">${isZh ? ".min.js 误报压降 60% 至 0.37% (2/542) · 封堵 Suricata/SecRule/YARA 外壳与爬虫夹带" : ".min.js FPR cut 60% to 0.37% (2/542) · Blocks rule/crawler wrapper smuggling"}</text>`;

    el.innerHTML = `<svg viewBox="0 0 1000 ${h}" role="img" aria-label="Holdout Macro-F1 and Unseen Benign False Positive Audit">${out}</svg>`;
    bindInteractive(el, tips);
  }

  // ---------------------------------------------------------------------------
  // 5. FIGURE 3: 14-Family Wild Threat Recall / FNR & 4-Tier OOD Triage
  // ---------------------------------------------------------------------------
  let fig3Filter = "all";

  function renderFigRecall() {
    const el = document.getElementById("fig-recall");
    if (!el) return;
    const isZh = lang() === "zh";
    const C = {
      ink: cssVar("--ink"), ink2: cssVar("--ink-2"), ink3: cssVar("--ink-3"),
      rule: cssVar("--rule-mid"), light: cssVar("--rule-light"), faint: cssVar("--rule-faint"),
      crimson: cssVar("--crimson"), blue: cssVar("--cerulean"), teal: cssVar("--teal"),
      ochre: cssVar("--ochre"), paper: cssVar("--paper-card"), alt: cssVar("--paper-alt")
    };

    const rows = WILD_RECALL_14.filter(function (d) {
      if (fig3Filter === "core") return d.recall >= 90;
      if (fig3Filter === "tail") return d.recall < 90;
      return true;
    });

    const topM = 38, rowH = 23.5, leftM = 158, plotW = 312;
    const h = Math.max(382, topM + rows.length * rowH + 34);
    const scaleX = function (v) { return leftM + (v / 100) * plotW; };
    const tips = {};

    let out = `<text x="4" y="16" class="svg-panel-label">a</text>`;
    out += `<text x="22" y="16" class="svg-title">${t("fig3PanelA")}</text>`;

    for (const tk of [0, 25, 50, 75, 100]) {
      const x = scaleX(tk);
      out += `<line x1="${x.toFixed(1)}" y1="${topM - 4}" x2="${x.toFixed(1)}" y2="${topM + rows.length * rowH + 2}" stroke="${tk === 100 ? C.rule : C.faint}" stroke-width="0.9"/>`;
      out += `<text x="${x.toFixed(1)}" y="${topM + rows.length * rowH + 16}" text-anchor="middle" class="svg-tick">${tk}%</text>`;
    }
    const xMean = scaleX(94.68);
    out += `<line x1="${xMean.toFixed(1)}" y1="${topM - 6}" x2="${xMean.toFixed(1)}" y2="${topM + rows.length * rowH + 2}" stroke="${C.crimson}" stroke-width="1.2" stroke-dasharray="3 3"/>`;
    out += `<text x="${(xMean - 4).toFixed(1)}" y="${topM - 8}" text-anchor="end" class="svg-tick" style="fill:${C.crimson};font-weight:700">${isZh ? "总检出 94.68% (精确 CWE 87.89%)" : "Recall 94.68% (Exact CWE 87.89%)"}</text>`;
    out += `<line x1="${leftM}" y1="${topM + rows.length * rowH + 2}" x2="${leftM + plotW}" y2="${topM + rows.length * rowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;
    out += `<line x1="${leftM}" y1="${topM - 4}" x2="${leftM}" y2="${topM + rows.length * rowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;

    rows.forEach(function (d, i) {
      const y = topM + i * rowH;
      const wRec = scaleX(d.recall) - leftM;
      const wFnr = plotW - wRec;
      const col = d.recall >= 95 ? C.teal : d.recall >= 85 ? C.blue : C.indigo || C.blue;
      const tipId = "f3r_" + i;
      tips[tipId] = {
        title: d.cls + " (" + d.cwe + " · " + d.attck + ")",
        rows: [
          [isZh ? "检出 / 总样本" : "Detected / Total", d.tp + " / " + d.n + " (" + d.recall.toFixed(2) + "%)"],
          [isZh ? "单包漏报 (FN / FNR)" : "Missed (FN / FNR)", d.fn + " (" + d.fnr.toFixed(2) + "%)"],
          [isZh ? "家族精确命中率" : "Exact Family Hit", d.exact.toFixed(2) + "%"],
          [isZh ? "边界说明" : "Boundary Note", isZh ? d.noteZh : d.noteEn]
        ]
      };
      out += `<g class="svg-interactive" data-tip-id="${tipId}">`;
      out += `<rect class="hover-bg" x="4" y="${y}" width="570" height="${rowH}" fill="transparent"/>`;
      out += `<text x="${leftM - 8}" y="${y + 15.5}" text-anchor="end" class="svg-row-label">${d.cls.replace(/^Atk/, "")} <tspan fill="${C.ink3}" font-size="9.2px">${d.cwe}</tspan></text>`;
      out += `<rect x="${leftM}" y="${y + 5}" width="${wRec.toFixed(1)}" height="12.5" rx="1.2" fill="${col}" fill-opacity="0.88"/>`;
      if (wFnr > 0.5) {
        out += `<rect x="${(leftM + wRec).toFixed(1)}" y="${y + 5}" width="${wFnr.toFixed(1)}" height="12.5" rx="1.2" fill="${C.ochre}" fill-opacity="0.28"/>`;
      }
      out += `<text x="${(leftM + plotW + 8).toFixed(1)}" y="${y + 15.5}" class="svg-tick" style="fill:${col};font-weight:700">${d.recall.toFixed(1)}% <tspan fill="${C.ink3}" font-weight="400">(${d.tp}/${d.n})</tspan></text>`;
      out += `</g>`;
    });

    // Panel b: Unseen WAF / 10.1K HF / 4-Tier Triage Funnel + Long-Doc Needle Localization
    const bx = 602, bw = 390;
    out += `<line x1="584" y1="8" x2="584" y2="${h - 8}" stroke="${C.light}" stroke-width="1"/>`;
    out += `<text x="${bx}" y="16" class="svg-panel-label">b</text>`;
    out += `<text x="${bx + 18}" y="16" class="svg-title">${t("fig3PanelB")}</text>`;

    const funnel = [
      { t: "Route-Isolated Bilateral HTTP Flows (2,886 Unseen)", p: 99.8, col: C.crimson, bg: cssVar("--crimson-soft"), m1: isZh ? "ResponseClass & TrafficClass 100.00% 准确率 · 0.00% 误报" : "ResponseClass & TrafficClass 100.00% Acc · 0.00% FPR", m2: isZh ? "RequestClass 99.22% 准确率 · 100% 攻击召回 · 0/1316 硬负例误报" : "RequestClass 99.22% Acc · 100% Attack Recall · 0/1316 Hard-Neg FP" },
      { t: "Wallarm GoTestWAF, Nemesida & 10.1K HF Precision", p: 99.90, col: C.teal, bg: cssVar("--teal-soft"), m1: isZh ? "GoTestWAF 98.25% / Nemesida 95.50% (双 0.00% FPR, 0/54)" : "GoTestWAF 98.25% / Nemesida 95.50% (both 0.00% FPR, 0/54)", m2: isZh ? "10.1K HF T3+T4 精确率 99.90% · 31.8K OOD T4 99.94%" : "10.1K HF T3+T4 Precision 99.90% · 31.8K OOD T4 99.94%" },
      { t: "T2_Review · T1_LowNoise · UnknownUnclassified", p: 76.0, col: C.blue, bg: cssVar("--cerulean-soft"), m1: isZh ? "T2 结合 HTTP 500/回显复核；零原语离群流量主动开集拒识" : "T2 correlates HTTP 500/echo; zero-prim outliers abstain cleanly", m2: isZh ? "落盘 128B SQ8 向量供 ClusterAndTag2x & Coreset 扩展自演进" : "Stores 128B SQ8 vectors for ClusterAndTag2x & Coreset scaling" }
    ];

    funnel.forEach(function (f, i) {
      const fy = 38 + i * 82;
      out += `<rect x="${bx}" y="${fy}" width="${bw}" height="72" rx="3" fill="${f.bg}" stroke="${f.col}" stroke-width="1.1"/>`;
      out += `<text x="${bx + 12}" y="${fy + 18}" class="svg-val" style="fill:${f.col}">${f.t}</text>`;
      out += `<text x="${bx + 12}" y="${fy + 35}" class="svg-tick" style="fill:${C.ink}">${f.m1}</text>`;
      out += `<text x="${bx + 12}" y="${fy + 51}" class="svg-sub">${f.m2}</text>`;
      out += `<rect x="${bx + 12}" y="${fy + 59}" width="${bw - 24}" height="4.5" rx="1" fill="${C.paper}"/>`;
      out += `<rect x="${bx + 12}" y="${fy + 59}" width="${((f.p / 100) * (bw - 24)).toFixed(1)}" height="4.5" rx="1" fill="${f.col}"/>`;
    });

    // Long-document needle localization box
    const ly = 288;
    out += `<rect x="${bx}" y="${ly}" width="${bw}" height="74" rx="3" fill="${C.paper}" stroke="${C.ink}" stroke-width="1.1"/>`;
    out += `<text x="${bx + 12}" y="${ly + 19}" class="svg-val">${isZh ? "5KB ~ 48KB 超长文档非围栏夹带定位 (N = 200)" : "5KB–48KB Long-Document Non-Fenced Needle Audit (N = 200)"}</text>`;
    out += `<text x="${bx + 12}" y="${ly + 38}" class="svg-tick" style="fill:${C.teal};font-weight:700">${isZh ? "威胁检出 98.00% (196/200) · 字节区间 [ByteStart, ByteEnd) 命中 97.50% (195/200)" : "Threat Detection 98.00% (196/200) · Exact [ByteStart, ByteEnd) Hit 97.50% (195/200)"}</text>`;
    out += `<text x="${bx + 12}" y="${ly + 56}" class="svg-sub">${isZh ? "消灭传统 ONNX/BERT 1024B 头部截断盲区，UTF-8 安全聚焦且忽略围栏教学示例" : "Eliminates 1024B BERT/ONNX truncation with UTF-8-safe focusing & fenced PoC gating"}</text>`;

    el.innerHTML = `<svg viewBox="0 0 1000 ${h}" role="img" aria-label="14-family unseen attack recall and triage">${out}</svg>`;
    bindInteractive(el, tips);
  }

  // ---------------------------------------------------------------------------
  // 6. FIGURE 4: 1 -> 20 Core Linear Scaling & Single-Core Latency Ladder
  // ---------------------------------------------------------------------------
  let fig4Mode = "qps";

  function renderFigScaling() {
    const el = document.getElementById("fig-scaling");
    if (!el) return;
    const isZh = lang() === "zh";
    const C = {
      ink: cssVar("--ink"), ink2: cssVar("--ink-2"), ink3: cssVar("--ink-3"),
      rule: cssVar("--rule-mid"), light: cssVar("--rule-light"), faint: cssVar("--rule-faint"),
      crimson: cssVar("--crimson"), blue: cssVar("--cerulean"), teal: cssVar("--teal"),
      ochre: cssVar("--ochre"), paper: cssVar("--paper-card"), alt: cssVar("--paper-alt")
    };

    const h = 336;
    const tips = {};
    let out = `<text x="4" y="16" class="svg-panel-label">a</text>`;
    out += `<text x="22" y="16" class="svg-title">${fig4Mode === "qps" ? t("fig4PanelA_qps") : t("fig4PanelA_gbps")}</text>`;

    // Panel a: 1 -> 20 Core Chart (left half: x=58..480, y=42..268)
    const pLeft = 64, pTop = 44, pW = 412, pH = 220;
    const xIdx = function (i) { return pLeft + (i / (CORE_SCALING.length - 1)) * pW; };

    if (fig4Mode === "qps") {
      const maxQ = 1500000;
      const sY = function (q) { return pTop + pH - (q / maxQ) * pH; };
      for (const tk of [0, 300000, 600000, 900000, 1200000, 1500000]) {
        const y = sY(tk);
        out += `<line x1="${pLeft}" y1="${y.toFixed(1)}" x2="${pLeft + pW}" y2="${y.toFixed(1)}" stroke="${C.faint}" stroke-width="0.9"/>`;
        out += `<text x="${pLeft - 6}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="svg-tick">${tk === 0 ? "0" : (tk / 1000000).toFixed(1) + "M"}</text>`;
      }
      // Ideal 1..16P linear reference dashed line
      out += `<line x1="${xIdx(0).toFixed(1)}" y1="${sY(95850).toFixed(1)}" x2="${xIdx(4).toFixed(1)}" y2="${sY(95850 * 15).toFixed(1)}" stroke="${C.rule}" stroke-width="1" stroke-dasharray="3 3"/>`;

      const pts = CORE_SCALING.map(function (d, i) { return xIdx(i).toFixed(1) + "," + sY(d.qps).toFixed(1); });
      const area = `${pLeft},${pTop + pH} ` + pts.join(" ") + ` ${xIdx(5).toFixed(1)},${pTop + pH}`;
      out += `<polygon points="${area}" fill="${C.crimson}" fill-opacity="0.12"/>`;
      out += `<polyline points="${pts.join(" ")}" fill="none" stroke="${C.crimson}" stroke-width="2.4"/>`;

      CORE_SCALING.forEach(function (d, i) {
        const x = xIdx(i), y = sY(d.qps);
        const tipId = "f4q_" + i;
        tips[tipId] = {
          title: d.label + " · Short512EmbedAndPredictParallel",
          rows: [
            ["Throughput", fmtInt(d.qps) + " QPS"],
            ["Amortized Latency", d.ns >= 1000 ? (d.ns / 1000).toFixed(2) + " µs/op" : d.ns.toFixed(1) + " ns/op"],
            ["Scaling Factor", d.qpsSpd.toFixed(2) + "× vs 1 core"],
            ["Heap Allocs", "0 B/op · 0 allocs/op"]
          ]
        };
        out += `<text x="${x.toFixed(1)}" y="${pTop + pH + 16}" text-anchor="middle" class="svg-tick">${d.cores}c</text>`;
        out += `<g class="svg-interactive" data-tip-id="${tipId}">`;
        out += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4.8" fill="${C.crimson}" stroke="${C.paper}" stroke-width="1.4"/>`;
        const lbl = d.qps >= 1000000 ? (d.qps / 1000000).toFixed(2) + "M" : Math.round(d.qps / 1000) + "k";
        out += `<text x="${x.toFixed(1)}" y="${(y - 10).toFixed(1)}" text-anchor="${i === 5 ? "end" : "middle"}" class="svg-tick" style="fill:${C.crimson};font-weight:700">${lbl} (${d.qpsSpd.toFixed(1)}×)</text>`;
        out += `</g>`;
      });
    } else {
      const maxG = 24;
      const sY = function (g) { return pTop + pH - (g / maxG) * pH; };
      for (const tk of [0, 6, 12, 18, 24]) {
        const y = sY(tk);
        out += `<line x1="${pLeft}" y1="${y.toFixed(1)}" x2="${pLeft + pW}" y2="${y.toFixed(1)}" stroke="${C.faint}" stroke-width="0.9"/>`;
        out += `<text x="${pLeft - 6}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="svg-tick">${tk}G</text>`;
      }
      const ptsBomb = CORE_SCALING.map(function (d, i) { return xIdx(i).toFixed(1) + "," + sY(d.bombGbps).toFixed(1); });
      const ptsClean = CORE_SCALING.map(function (d, i) { return xIdx(i).toFixed(1) + "," + sY(d.cleanGbps).toFixed(1); });
      const ptsFlood = CORE_SCALING.map(function (d, i) { return xIdx(i).toFixed(1) + "," + sY(d.floodGbps).toFixed(1); });

      out += `<polyline points="${ptsBomb.join(" ")}" fill="none" stroke="${C.crimson}" stroke-width="2.3"/>`;
      out += `<polyline points="${ptsClean.join(" ")}" fill="none" stroke="${C.teal}" stroke-width="2.2"/>`;
      out += `<polyline points="${ptsFlood.join(" ")}" fill="none" stroke="${C.blue}" stroke-width="1.8" stroke-dasharray="4 2"/>`;

      CORE_SCALING.forEach(function (d, i) {
        const x = xIdx(i);
        const tipId = "f4g_" + i;
        tips[tipId] = {
          title: d.label + " · 64KB Streaming Bandwidth",
          rows: [
            ["Dense Attack Top-3", d.bombGbps.toFixed(2) + " Gbps (" + d.bombMB.toFixed(0) + " MB/s · " + d.bombSpd.toFixed(2) + "×)"],
            ["Clean .min.js (0 alloc)", d.cleanGbps.toFixed(2) + " Gbps (" + d.cleanMB.toFixed(0) + " MB/s · " + d.cleanSpd.toFixed(2) + "×)"],
            ["Subchain Flood (0 alloc)", d.floodGbps.toFixed(2) + " Gbps (" + d.floodMB.toFixed(0) + " MB/s · " + d.floodSpd.toFixed(2) + "×)"]
          ]
        };
        out += `<text x="${x.toFixed(1)}" y="${pTop + pH + 16}" text-anchor="middle" class="svg-tick">${d.cores}c</text>`;
        out += `<g class="svg-interactive" data-tip-id="${tipId}">`;
        out += `<circle cx="${x.toFixed(1)}" cy="${sY(d.bombGbps).toFixed(1)}" r="4.4" fill="${C.crimson}" stroke="${C.paper}" stroke-width="1.2"/>`;
        out += `<circle cx="${x.toFixed(1)}" cy="${sY(d.cleanGbps).toFixed(1)}" r="4.2" fill="${C.teal}" stroke="${C.paper}" stroke-width="1.2"/>`;
        out += `</g>`;
      });
      out += `<text x="${(xIdx(5) - 6).toFixed(1)}" y="${(sY(21.85) - 9).toFixed(1)}" text-anchor="end" class="svg-tick" style="fill:${C.crimson};font-weight:700">21.85 Gbps (Top-N · 15.4×)</text>`;
      out += `<text x="${(xIdx(5) - 6).toFixed(1)}" y="${(sY(11.20) - 9).toFixed(1)}" text-anchor="end" class="svg-tick" style="fill:${C.teal};font-weight:700">11.20 Gbps (Clean · 15.5×)</text>`;
    }

    out += `<line x1="${pLeft}" y1="${pTop + pH}" x2="${pLeft + pW}" y2="${pTop + pH}" stroke="${C.ink2}" stroke-width="1"/>`;
    out += `<line x1="${pLeft}" y1="${pTop}" x2="${pLeft}" y2="${pTop + pH}" stroke="${C.ink2}" stroke-width="1"/>`;
    out += `<text x="${pLeft + pW / 2}" y="${pTop + pH + 36}" text-anchor="middle" class="svg-axis-label">${isZh ? "并发核数 GOMAXPROCS (Apple M1 Ultra: 16P + 4E · 100% 只读无锁)" : "GOMAXPROCS Cores (Apple M1 Ultra: 16P + 4E · 100% Read-Only Lock-Free)"}</text>`;

    // Panel b: Single-Core Latency Ladder (log10 scale from 0.03 µs to 1000 µs)
    out += `<line x1="504" y1="8" x2="504" y2="${h - 8}" stroke="${C.light}" stroke-width="1"/>`;
    out += `<text x="518" y="16" class="svg-panel-label">b</text>`;
    out += `<text x="536" y="16" class="svg-title">${t("fig4PanelB")}</text>`;

    const bLeft = 690, bW = 224, bTop = 42, bRowH = 29;
    const logMin = Math.log10(0.03), logMax = Math.log10(1200);
    const sLog = function (us) {
      const v = Math.log10(Math.max(0.03, Math.min(1200, us)));
      return bLeft + ((v - logMin) / (logMax - logMin)) * bW;
    };
    const logTicks = [
      { v: 0.05, l: "50ns" }, { v: 1, l: "1µs" }, { v: 10, l: "10µs" }, { v: 100, l: "100µs" }, { v: 1000, l: "1ms" }
    ];
    for (const tk of logTicks) {
      const x = sLog(tk.v);
      out += `<line x1="${x.toFixed(1)}" y1="${bTop - 4}" x2="${x.toFixed(1)}" y2="${bTop + SINGLE_CORE_OPS.length * bRowH + 2}" stroke="${C.faint}" stroke-width="0.9"/>`;
      out += `<text x="${x.toFixed(1)}" y="${bTop + SINGLE_CORE_OPS.length * bRowH + 16}" text-anchor="middle" class="svg-tick">${tk.l}</text>`;
    }
    out += `<line x1="${bLeft}" y1="${bTop + SINGLE_CORE_OPS.length * bRowH + 2}" x2="${bLeft + bW}" y2="${bTop + SINGLE_CORE_OPS.length * bRowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;
    out += `<line x1="${bLeft}" y1="${bTop - 4}" x2="${bLeft}" y2="${bTop + SINGLE_CORE_OPS.length * bRowH + 2}" stroke="${C.ink2}" stroke-width="1"/>`;

    SINGLE_CORE_OPS.forEach(function (d, i) {
      const y = bTop + i * bRowH + bRowH / 2;
      const x1 = sLog(d.nsVal);
      const col = d.zeroAlloc ? C.teal : C.blue;
      const tipId = "f4op_" + i;
      tips[tipId] = {
        title: d.op,
        rows: [
          ["Apple M1 Ultra (1c)", d.m1Lat + " (" + d.m1Tput + ")"],
          ["Intel Core i5-13490F (1c AVX2)", d.xeonLat + " (" + d.xeonTput + ")"],
          ["Heap Allocs", d.alloc]
        ]
      };
      const shortOp = d.op.replace("ShortCircuit", "Cutoff").replace("EmbedAndPredictFast", "Embed+Pred").replace("Streaming64K", "Stream64K");
      out += `<g class="svg-interactive" data-tip-id="${tipId}">`;
      out += `<rect class="hover-bg" x="512" y="${(y - bRowH / 2).toFixed(1)}" width="484" height="${bRowH}" fill="transparent"/>`;
      out += `<text x="${bLeft - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="svg-row-label">${shortOp}</text>`;
      out += `<rect x="${bLeft}" y="${(y - 5).toFixed(1)}" width="${Math.max(4, x1 - bLeft).toFixed(1)}" height="10" rx="1.5" fill="${col}" fill-opacity="0.85"/>`;
      out += `<text x="${(bLeft + bW + 6).toFixed(1)}" y="${(y + 3.5).toFixed(1)}" class="svg-tick" style="fill:${col};font-weight:700">${d.m1Lat}</text>`;
      out += `</g>`;
    });

    el.innerHTML = `<svg viewBox="0 0 1000 ${h}" role="img" aria-label="1 to 20 core scaling and single-core latency">${out}</svg>`;
    bindInteractive(el, tips);
  }

  // ---------------------------------------------------------------------------
  // 7. FIGURE 5: 6-Pillar Algorithmic Ablation & EdgeGuard Anti-DDoS Quarantine
  // ---------------------------------------------------------------------------
  function renderFigPillars() {
    const el = document.getElementById("fig-pillars");
    if (!el) return;
    const isZh = lang() === "zh";
    const C = {
      ink: cssVar("--ink"), ink2: cssVar("--ink-2"), ink3: cssVar("--ink-3"),
      rule: cssVar("--rule-mid"), light: cssVar("--rule-light"), faint: cssVar("--rule-faint"),
      crimson: cssVar("--crimson"), blue: cssVar("--cerulean"), teal: cssVar("--teal"),
      ochre: cssVar("--ochre"), paper: cssVar("--paper-card"), alt: cssVar("--paper-alt")
    };

    const h = 292;
    let out = `<text x="4" y="16" class="svg-panel-label">a</text>`;
    out += `<text x="22" y="16" class="svg-title">${t("fig5PanelA")}</text>`;

    // Panel a: 3 horizontal paired A/B comparisons showing why SecVec doesn't melt on adversarial traffic
    const ablations = [
      {
        title: isZh ? "1 · 64KB 对抗子链洪泛 (select union ${jndi: ×1000)" : "1 · 64KB Adversarial Subchain Flood (select union ${jndi: ×1000)",
        beforeLbl: isZh ? "无 gateDB (cLocs 位置爆炸)" : "Without gateDB (cLocs explosion)", beforeVal: "29.9 Mbps", beforeW: 16,
        afterLbl: isZh ? "双生无位置门控库 gateDB (20c)" : "Twin locationless gateDB (20c)", afterVal: "11.04 Gbps (369× vs 1c naive · 36.9×/core)", afterW: 310, col: C.crimson
      },
      {
        title: isZh ? "2 · HTTP 报文单遍零拷贝拆解 + 全参数向量化 (DissectHTTPFlow2x128)" : "2 · Single-Pass HTTP Dissection & Param Embedding (DissectHTTPFlow2x128)",
        beforeLbl: isZh ? "v0.2.5 多遍扫描 (75 allocs/op)" : "Pre-v0.2.6 multi-pass (75 allocs/op)", beforeVal: "28.9 µs (34.6k flows/s)", beforeW: 250,
        afterLbl: isZh ? "v0.2.10 单遍 Ragel 拆解 (7 allocs/op)" : "v0.2.10 single-pass Ragel (7 allocs/op)", afterVal: "9.71 µs (103k flows/s · 3.0× faster)", afterW: 84, col: C.teal
      },
      {
        title: isZh ? "3 · 29 类 DeepV3 + 56×D5 无分支对称树 + 304 质心 (C99 NEON/AVX2)" : "3 · 29-Class DeepV3 + 56×D5 Oblivious GBDT + 304 Protos (NEON/AVX2)",
        beforeLbl: isZh ? "纯 Go 参考前向推理 (0 CGO)" : "Pure-Go reference forward", beforeVal: "13.8 µs (parity < 1e-4)", beforeW: 230,
        afterLbl: isZh ? "16 路 _mm256_fmadd_ps + 位运算寻址" : "16-wide _mm256_fmadd_ps + bit-shift", afterVal: "3.52 µs (284k QPS/c · 3.9× · 0 alloc)", afterW: 59, col: C.blue
      }
    ];

    ablations.forEach(function (ab, i) {
      const y = 36 + i * 82;
      out += `<text x="12" y="${y + 12}" class="svg-axis-label">${ab.title}</text>`;
      out += `<text x="12" y="${y + 31}" class="svg-sub">${ab.beforeLbl}</text>`;
      out += `<rect x="196" y="${y + 21}" width="${ab.beforeW}" height="11" rx="1.5" fill="${C.rule}"/>`;
      out += `<text x="${202 + ab.beforeW}" y="${y + 30.5}" class="svg-tick" style="fill:${C.ink3}">${ab.beforeVal}</text>`;

      out += `<text x="12" y="${y + 51}" class="svg-sub" style="fill:${ab.col};font-weight:600">${ab.afterLbl}</text>`;
      out += `<rect x="196" y="${y + 41}" width="${ab.afterW}" height="12" rx="1.5" fill="${ab.col}"/>`;
      out += `<text x="${Math.min(370, 202 + ab.afterW)}" y="${y + 51}" class="svg-tick" style="fill:${ab.col};font-weight:700">${ab.afterVal}</text>`;
    });

    // Panel b: EdgeGuard Anti-DDoS Lifecycle & Fixed Memory Architecture
    const bx = 532, bw = 456;
    out += `<line x1="516" y1="8" x2="516" y2="${h - 8}" stroke="${C.light}" stroke-width="1"/>`;
    out += `<text x="${bx}" y="16" class="svg-panel-label">b</text>`;
    out += `<text x="${bx + 18}" y="16" class="svg-title">${t("fig5PanelB")}</text>`;

    // Packet 1 -> Packet 2..N visual timeline
    out += `<rect x="${bx}" y="38" width="${bw}" height="74" rx="3" fill="${cssVar("--crimson-soft")}" stroke="${C.crimson}" stroke-width="1.1"/>`;
    out += `<text x="${bx + 12}" y="57" class="svg-val" style="fill:${C.crimson}">${isZh ? "首包触发 (Packet #1)：64KB 炸弹自检或跨 CWE 滑窗累计达标" : "Packet #1 Trigger: 64KB HighDensityBomb or Cross-CWE Window Threshold"}</text>`;
    out += `<text x="${bx + 12}" y="75" class="svg-tick">${isZh ? "单包 369 µs 检出 HighDensityBomb=true → 立即写入分片封禁截止时间 BlockedUntil" : "369 µs Top-3 bomb detection → immediately stamps per-shard BlockedUntil + cooldown report"}</text>`;
    out += `<text x="${bx + 12}" y="93" class="svg-sub">${isZh ? "按 ReportCooldown 懒加载输出结构化风险卡片（避免告警日志风暴反向打垮 SIEM）" : "Rate-limited BuildReport(now) prevents SIEM alert-storm self-DoS"}</text>`;

    out += `<text x="${bx + bw / 2}" y="128" text-anchor="middle" class="svg-val" style="fill:${C.teal}">↓ ${isZh ? "单核 CPU 开销立降 244× ~ 8,600×" : "244× to 8,600× Instant CPU Cost Reduction"} ↓</text>`;

    out += `<rect x="${bx}" y="138" width="${bw}" height="76" rx="3" fill="${cssVar("--teal-soft")}" stroke="${C.teal}" stroke-width="1.2"/>`;
    out += `<text x="${bx + 12}" y="157" class="svg-val" style="fill:${C.teal}">${isZh ? "后续洪泛包 (Packet #2..∞)：零 CGO · 零分词 · 零分配极速短路" : "Subsequent Flood Packets (#2..∞): Zero-CGO, Zero-Parse, Zero-Alloc Cutoff"}</text>`;
    out += `<text x="${bx + 12}" y="175" class="svg-tick" style="font-weight:700">1-Core: 42.7 ns (M1) / 116.0 ns (Xeon)  |  20c Same Hot IP: 207.2 ns</text>`;
    out += `<text x="${bx + 12}" y="193" class="svg-sub">${isZh ? "分布式多源僵尸网络均匀散列至 64 个 FNV-1a 分片 → 整机短路能力 > 1 亿 QPS" : "Distributed multi-IP botnet across 64 FNV-1a shards → >100M QPS node cutoff capacity"}</text>`;

    out += `<rect x="${bx}" y="226" width="${bw}" height="52" rx="3" fill="${C.alt}" stroke="${C.rule}" stroke-width="1"/>`;
    out += `<text x="${bx + 12}" y="245" class="svg-val">${isZh ? "固定组相联内存上限：64 Shards × 64 Buckets × 4 Ways = 16,384 IP 槽位 (≈ 320 KB)" : "Bounded Set-Associative RAM: 64 Shards × 64 Buckets × 4 Ways = 16,384 Slots (~320 KB)"}</text>`;
    out += `<text x="${bx + 12}" y="263" class="svg-sub">${isZh ? "彻底杜绝海量随机伪造源 IP DDoS 导致的 Go map 无限扩容与 OOM" : "Eliminates unbounded Go map growth and OOM under spoofed random-IP DDoS floods"}</text>`;

    el.innerHTML = `<svg viewBox="0 0 1000 ${h}" role="img" aria-label="Algorithmic ablation and EdgeGuard anti-DDoS profile">${out}</svg>`;
  }

  // ---------------------------------------------------------------------------
  // 8. Auto-Rendered LaTeX booktabs Tables
  // ---------------------------------------------------------------------------
  function renderTables() {
    const isZh = lang() === "zh";

    // Table 1: Full-Stack Models Holdout
    const tModels = document.getElementById("tbl-models-body");
    if (tModels) {
      let html = HOLDOUT_MODELS.map(function (d) {
        const cls = d.tier === "core" ? "wave-known" : d.tier === "256d" ? "wave-w3" : d.tier === "http" ? "wave-w1" : "wave-w2";
        return `<tr>
          <td><code>${d.name}</code> <span class="wave-badge ${cls}">${d.badge}</span></td>
          <td class="num-col">${d.classes}</td>
          <td class="num-col">${d.train === null ? "—" : fmtInt(d.train)} / ${fmtInt(d.evalN)}</td>
          <td class="num-col">${d.acc.toFixed(2)}%</td>
          <td class="num-col col-hi">${(d.macroF1 / 100).toFixed(4)}</td>
          <td class="num-col col-ok">${d.fpr}</td>
          <td class="num-col col-ok">${d.hardFpr}</td>
          <td class="num-col">${d.bytes}</td>
        </tr>`;
      }).join("");
      html += `<tr class="row-total">
        <td>${isZh ? "内置 5 个生产 .svmodel v3+GBDT 制品合计 (63 训练类 + 开集拒识)" : "5 Embedded Production .svmodel v3+GBDT Artifacts Combined (63 Trained + Open-Set)"}</td>
        <td class="num-col">63+1</td>
        <td class="num-col">${fmtInt(HOLDOUT_MODELS.reduce((sum, d) => sum + (d.train || 0), 0))} / 1,819</td>
        <td class="num-col col-ok">99.18–100%</td>
        <td class="num-col col-hi">0.9927–1.00</td>
        <td class="num-col col-ok">0.00% (0/1,051)</td>
        <td class="num-col col-ok">0.00% (0/211)</td>
        <td class="num-col col-hi">659.6 KB</td>
      </tr>`;
      tModels.innerHTML = html;
    }

    // Table 2: Wild Benign FPR & Anti-Smuggling
    const tFpr = document.getElementById("tbl-fpr-body");
    if (tFpr) {
      let html = WILD_BENIGN_FPR.map(function (d) {
        return `<tr>
          <td><strong>${isZh ? d.genreZh : d.genreEn}</strong></td>
          <td class="num-col">${fmtInt(d.n)}</td>
          <td class="num-col">${d.fp}</td>
          <td class="num-col ${d.fp === 0 ? "col-ok" : "col-hi"}">${d.fpr.toFixed(2)}%</td>
          <td><code>${d.targetClass}</code></td>
          <td>${isZh ? d.noteZh : d.noteEn}</td>
        </tr>`;
      }).join("");
      html += `<tr class="row-subtotal">
        <td>${isZh ? "wild_holdout 真实复杂业务负样本合计" : "wild_holdout Complex Benign Subtotal"}</td>
        <td class="num-col">1,845</td>
        <td class="num-col">4</td>
        <td class="num-col col-ok">0.22%</td>
        <td><code>Tier=T0_Benign</code></td>
        <td>${isZh ? "99.78% 特异度 · source_code/prose/structured 三项 0.00%" : "99.78% specificity · 0.00% FPR on source_code, prose & structured"}</td>
      </tr>
      <tr class="row-total">
        <td>${isZh ? "红队反夹带对抗载荷 (Suricata/SecRule/YARA/Regex/爬虫外壳)" : "Red-Team Wrapper Anti-Smuggling Adversarial Suite"}</td>
        <td class="num-col">32</td>
        <td class="num-col col-ok">32 / 32 TP</td>
        <td class="num-col col-hi">100.0% Recall</td>
        <td><code>IsAttack=true</code></td>
        <td>${isZh ? "0 绕过 · 引号感知括号深度与爬虫反夹带门控阻止外壳洗白" : "0 bypasses · quote-aware depth & crawler anti-smuggling guards"}</td>
      </tr>`;
      tFpr.innerHTML = html;
    }

    // Table 3: 14-Family Wild Recall, Third-Party WAF & HF Unseen Suite
    const tRec = document.getElementById("tbl-recall-body");
    if (tRec) {
      let html = WILD_RECALL_14.map(function (d) {
        return `<tr>
          <td><code>${d.cls}</code></td>
          <td><code>${d.cwe}</code> · <code>${d.attck}</code></td>
          <td class="num-col">${fmtInt(d.n)}</td>
          <td class="num-col col-ok">${fmtInt(d.tp)}</td>
          <td class="num-col">${fmtInt(d.fn)}</td>
          <td class="num-col ${d.recall >= 95 ? "col-ok" : "col-hi"}">${d.recall.toFixed(2)}%</td>
          <td class="num-col">${d.fnr.toFixed(2)}%</td>
          <td>${isZh ? d.noteZh : d.noteEn}</td>
        </tr>`;
      }).join("");
      html += `<tr class="row-subtotal">
        <td><code>Long-Doc Needle (5–48KB)</code></td>
        <td>${isZh ? "跨家族中后段非围栏夹带" : "Mid/Tail Non-Fenced Injection"}</td>
        <td class="num-col">200</td>
        <td class="num-col col-ok">196 (195 loc)</td>
        <td class="num-col">4 (5 loc)</td>
        <td class="num-col col-ok">98.0% / 97.5%</td>
        <td class="num-col">2.00%</td>
        <td>${isZh ? "精确返回异常段落字节偏移 [ByteStart, ByteEnd)" : "Returns exact [ByteStart, ByteEnd) byte span"}</td>
      </tr>
      <tr class="row-subtotal">
        <td><code>Route-Isolated HTTP Flows</code></td>
        <td>${isZh ? "2,886 未见路由外部双边流" : "2,886 Unseen-Route Bilateral Flows"}</td>
        <td class="num-col">2,886</td>
        <td class="num-col col-ok">100% Resp/Tfc</td>
        <td class="num-col">0 FP</td>
        <td class="num-col col-ok">99.22–100%</td>
        <td class="num-col">0.00% FPR</td>
        <td>${isZh ? "Request 99.22% (攻击召回 100%) · Response/Traffic 双 100.00%" : "Request 99.22% (100% atk recall) · Response/Traffic 100.00%"}</td>
      </tr>
      <tr class="row-subtotal">
        <td><code>Wallarm GoTestWAF</code></td>
        <td>${isZh ? "第三方未见 WAF 绕过集" : "Third-Party Unseen WAF"}</td>
        <td class="num-col">114 (+47 ben)</td>
        <td class="num-col col-ok">112 (0 FP)</td>
        <td class="num-col">2</td>
        <td class="num-col col-ok">98.25%</td>
        <td class="num-col">1.75%</td>
        <td>${isZh ? "精确家族 86.84% · 良性 FPR 0.00% (0/47)" : "Exact family 86.84% · Benign FPR 0.00% (0/47)"}</td>
      </tr>
      <tr class="row-subtotal">
        <td><code>Nemesida WAF Bypass</code></td>
        <td>${isZh ? "第三方未见 WAF 绕过集" : "Third-Party Unseen WAF"}</td>
        <td class="num-col">511 (+7 ben)</td>
        <td class="num-col col-ok">488 (0 FP)</td>
        <td class="num-col">23</td>
        <td class="num-col col-ok">95.50%</td>
        <td class="num-col">4.50%</td>
        <td>${isZh ? "精确家族 83.95% · 良性 FPR 0.00% (0/7)" : "Exact family 83.95% · Benign FPR 0.00% (0/7)"}</td>
      </tr>
      <tr class="row-subtotal">
        <td><code>Official HF Test (5 sets)</code></td>
        <td>${isZh ? "10,160 官方未见 HF 测试" : "10,160 Official HF Test"}</td>
        <td class="num-col">7,310 (+2,850 ben)</td>
        <td class="num-col col-ok">5,461 (16 FP)</td>
        <td class="num-col">1,849</td>
        <td class="num-col col-hi">74.71%</td>
        <td class="num-col">25.29%</td>
        <td>${isZh ? "Binary Prec 99.71% · FPR 0.56% · T3+T4 Prec 99.90%" : "Binary Prec 99.71% · FPR 0.56% · T3+T4 Prec 99.90%"}</td>
      </tr>
      <tr class="row-subtotal">
        <td><code>WCP 2025–2026 Malicious</code></td>
        <td>${isZh ? "openappsec 73,924 真实攻击" : "openappsec 73,924 Real Exploits"}</td>
        <td class="num-col">73,924</td>
        <td class="num-col col-ok">69,260</td>
        <td class="num-col">4,664</td>
        <td class="num-col col-ok">93.69%</td>
        <td class="num-col">6.31%</td>
        <td>${isZh ? "Log4Shell 99.09% · Shellshock 100% · CmdExe 94.00% · XSS 99.37%" : "Log4Shell 99.09% · Shellshock 100% · CmdExe 94.00% · XSS 99.37%"}</td>
      </tr>
      <tr class="row-subtotal">
        <td><code>Live Shadow-WAF 60m Soak</code></td>
        <td>${isZh ? "线上 47,431 请求全量 LLM 审计" : "47,431 Live Reqs Full LLM Audit"}</td>
        <td class="num-col">13,431</td>
        <td class="num-col col-ok">13,426 (0 SecVec FP)</td>
        <td class="num-col">—</td>
        <td class="num-col col-ok">99.96% Prec</td>
        <td class="num-col">0.000% FP</td>
        <td>${isZh ? "0.8–3.6% Edge CPU · 盲注 SQLi/XSS/CRLF 精准检出 · 0 误报" : "0.8–3.6% Edge CPU · Live blind-SQLi/XSS/CRLF caught · 0 SecVec FP"}</td>
      </tr>
      <tr class="row-total">
        <td colspan="2">${isZh ? "wild_holdout 14 大真实攻击家族总计" : "wild_holdout All 14 Unseen Attack Families Total"}</td>
        <td class="num-col">1,709</td>
        <td class="num-col col-ok">1,618</td>
        <td class="num-col">91</td>
        <td class="num-col col-hi">94.68% (Exact 87.89%)</td>
        <td class="num-col">5.32%</td>
        <td>${isZh ? "Exact Family 1,502/1,709 · 孤立短词由 EdgeGuard 会话层锁定" : "Exact Family 1,502/1,709 · bare fuzz tokens caught by EdgeGuard"}</td>
      </tr>`;
      tRec.innerHTML = html;
    }

    // Table 4: 4-Tier Triage
    const tTri = document.getElementById("tbl-triage-body");
    if (tTri) {
      tTri.innerHTML = TRIAGE_TIERS.map(function (d, idx) {
        return `<tr>
          <td><code>${d.tier}</code></td>
          <td class="num-col">${d.gate}</td>
          <td class="num-col ${idx <= 1 ? "col-ok" : ""}">${d.oodPrec}</td>
          <td class="num-col">${d.fdr}</td>
          <td class="num-col col-hi">${d.wildPrec}</td>
          <td>${isZh ? d.policyZh : d.policyEn}</td>
        </tr>`;
      }).join("");
    }

    // Table 5: 1 -> 20 Core Scaling
    const tScale = document.getElementById("tbl-scaling-body");
    if (tScale) {
      tScale.innerHTML = CORE_SCALING.map(function (d) {
        const hi = d.cores >= 16;
        return `<tr class="${d.cores === 16 ? "row-subtotal" : d.cores === 20 ? "row-total" : ""}">
          <td><strong>${d.label}</strong></td>
          <td class="num-col ${hi ? "col-hi" : ""}">${fmtInt(d.qps)} QPS (${d.ns >= 1000 ? (d.ns / 1000).toFixed(2) + " µs" : d.ns.toFixed(1) + " ns"})</td>
          <td class="num-col ${hi ? "col-ok" : ""}">${d.cleanGbps.toFixed(2)} Gbps (${d.cleanMB.toFixed(0)} MB/s)</td>
          <td class="num-col ${hi ? "col-hi" : ""}">${d.bombGbps.toFixed(2)} Gbps (${d.bombMB.toFixed(0)} MB/s)</td>
          <td class="num-col">${d.floodGbps.toFixed(2)} Gbps (${d.floodMB.toFixed(0)} MB/s)</td>
          <td class="num-col col-ok">${d.qpsSpd.toFixed(2)}× – ${d.floodSpd.toFixed(2)}×</td>
        </tr>`;
      }).join("");
    }

    // Table 6: Single-Core Latency & Allocs
    const tSingle = document.getElementById("tbl-singlecore-body");
    if (tSingle) {
      tSingle.innerHTML = SINGLE_CORE_OPS.map(function (d) {
        return `<tr>
          <td><code>${d.op}</code><div style="font-size:11px;color:var(--ink-3)">${isZh ? d.descZh : d.descEn}</div></td>
          <td class="num-col col-hi">${d.m1Lat}</td>
          <td class="num-col">${d.m1Tput}</td>
          <td class="num-col">${d.xeonLat}</td>
          <td class="num-col">${d.xeonTput}</td>
          <td class="num-col ${d.zeroAlloc ? "col-ok" : ""}">${d.alloc}</td>
        </tr>`;
      }).join("");
    }

    // Table 7: 256-Dim Matryoshka Specification
    const tDims = document.getElementById("tbl-dims-body");
    if (tDims) {
      tDims.innerHTML = DIM_TIERS.map(function (d) {
        return `<tr>
          <td><code>${d.tier}</code></td>
          <td class="num-col"><code>${d.range}</code></td>
          <td><code>${d.kind}</code></td>
          <td class="num-col">${d.sq8}</td>
          <td>${isZh ? d.descZh : d.descEn}</td>
        </tr>`;
      }).join("");
    }
  }

  function renderAll() {
    renderFigArch();
    renderFigFPR();
    renderFigRecall();
    renderFigScaling();
    renderFigPillars();
    renderTables();
  }

  function bindFigControls() {
    document.querySelectorAll("[data-fig3-filter]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        fig3Filter = btn.getAttribute("data-fig3-filter");
        document.querySelectorAll("[data-fig3-filter]").forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === btn));
        });
        renderFigRecall();
      });
    });
    document.querySelectorAll("[data-fig4-mode]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        fig4Mode = btn.getAttribute("data-fig4-mode");
        document.querySelectorAll("[data-fig4-mode]").forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === btn));
        });
        renderFigScaling();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindFigControls();
    renderAll();

    const obs = new MutationObserver(function () {
      renderAll();
    });
    obs.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme", "data-lang"]
    });
  });

  window.SecVecCharts = { renderAll: renderAll };
})();
