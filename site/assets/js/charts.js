/* =============================================================================
   charts.js — Nature-Publication-Grade Vector SVG Figures & Booktabs Tables
   Single source of truth for all verified SecVec v0.2.4 GA empirical benchmarks.
   Zero external dependencies; theme-aware (CSS variables) & bilingual (EN/ZH).
   ============================================================================= */
(function () {
  "use strict";

  // ---------------------------------------------------------------------------
  // 1. Verified Empirical Benchmark Datasets (v0.2.4 GA)
  // ---------------------------------------------------------------------------
  const HOLDOUT_MODELS = [
    { name: "Matryoshka PVec2x (128d)", badge: "payload.svmodel", tier: "core", classes: 27, train: 4558, evalN: 649, acc: 98.77, macroF1: 98.77, atkF1: 98.05, fpr: "0.00% (0/240)", hardFpr: "0.00% (0/130)", bytes: "82,161 B" },
    { name: "Full-Stack PVec4x (256d)", badge: "256d full", tier: "256d", classes: 27, train: 4558, evalN: 649, acc: 99.54, macroF1: 99.55, atkF1: 99.36, fpr: "0.00% (0/240)", hardFpr: "0.00% (0/130)", bytes: "—" },
    { name: "m128.Downgrade(64d)", badge: "0-retrain crop", tier: "64d", classes: 27, train: 4558, evalN: 649, acc: 98.00, macroF1: 97.80, atkF1: 97.14, fpr: "0.00% (0/240)", hardFpr: "0.00% (0/130)", bytes: "—" },
    { name: "Standalone PVec (64d)", badge: "64d gate", tier: "64d", classes: 27, train: 4558, evalN: 649, acc: 97.84, macroF1: 97.44, atkF1: 97.41, fpr: "0.00% (0/240)", hardFpr: "0.00% (0/130)", bytes: "—" },
    { name: "HTTP RequestClass (128d)", badge: "request.svmodel", tier: "http", classes: 8, train: 1500, evalN: 500, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/420)", hardFpr: "—", bytes: "41,385 B" },
    { name: "HTTP ResponseClass (128d)", badge: "response.svmodel", tier: "http", classes: 9, train: 750, evalN: 250, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/190)", hardFpr: "—", bytes: "42,297 B" },
    { name: "HTTP TrafficClass (128d)", badge: "traffic.svmodel", tier: "http", classes: 8, train: 750, evalN: 250, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/120)", hardFpr: "—", bytes: "42,399 B" },
    { name: "Transport WireClass (256d)", badge: "wire.svmodel", tier: "256d", classes: 9, train: 252, evalN: 84, acc: 100.00, macroF1: 100.00, atkF1: 100.00, fpr: "0.00% (0/36)", hardFpr: "0.00% (0/36)", bytes: "86,408 B" }
  ];

  const WILD_BENIGN_FPR = [
    { genreEn: "JSON / OpenAPI / Structured Config", genreZh: "大型 JSON / OpenAPI / 结构化配置", n: 300, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignStructured", noteEn: "Deeply nested REST/GraphQL payloads & JWTs", noteZh: "深层嵌套 REST/GraphQL 参数与长 JWT 令牌" },
    { genreEn: "Technical Prose / Docs / Search", genreZh: "自然技术散文 / 文档 / 搜索词", n: 215, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignNaturalText", noteEn: "Prose containing SQL/cmd keywords (select, union, admin)", noteZh: "含 select/union/script/admin 等敏感词的自然英文/中文段落" },
    { genreEn: "Admin WAF / Suricata / YARA Regex", genreZh: "管理面正则 / Suricata / SecRule / YARA", n: 40, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignRegexRule", noteEn: "No-CWE benign anchor (0 CWE pollution, 0 self-lockout)", noteZh: "无 CWE 良性锚点（0 CWE 污染，策略下发不自锁）", isRule: true },
    { genreEn: "Nginx / K8s / Systemd Config & Logs", genreZh: "Nginx / K8s / Systemd 运维配置与日志", n: 30, fp: 0, fpr: 0.00, spec: 100.00, targetClass: "BenignConfigLog", noteEn: "Multi-line ops configs, Java stacktraces & CLI tables", noteZh: "多行配置文件、访问日志、堆栈回放与 CLI 状态表", isRule: true },
    { genreEn: "Polyglot Source Code (Go/TS/Py/SQL)", genreZh: "多语言源码文件 (Go/TS/Py/Java/SQL)", n: 430, fp: 1, fpr: 0.23, spec: 99.77, targetClass: "BenignCodeJS", noteEn: "Real GitHub source files with string templates & regexes", noteZh: "真实开源仓库源码文件（含模板字符串与内联查询）" },
    { genreEn: "Security Tech Blogs (Fenced Exploits)", genreZh: "安全技术博客 (含围栏漏洞代码块)", n: 355, fp: 1, fpr: 0.28, spec: 99.72, targetClass: "BenignMarkupDoc", noteEn: "Markdown writeups containing ```sql / ```bash PoCs", noteZh: "含 ```sql / ```bash 漏洞 PoC 代码块的安全研究文章" },
    { genreEn: "Minified JS Bundles (React/Three .min.js)", genreZh: "前端混淆压缩包 (React/Three/Monaco .min.js)", n: 545, fp: 5, fpr: 0.92, spec: 99.08, targetClass: "BenignCodeJS", noteEn: "Dense AST punctuation, eval/Function tokens & webpack chunks", noteZh: "高符号密度 Webpack/Rollup 压缩产物（含大量括号与转义）" }
  ];

  const WILD_RECALL_14 = [
    { cls: "AtkJNDI", cwe: "CWE-917", attck: "T1190", n: 9, tp: 9, fn: 0, recall: 100.00, fnr: 0.00, exact: 100.00, group: "core", noteEn: "3-pass ${lower:...} / ${::-j} de-obfuscation", noteZh: "3 遍 ${lower:...} / ${::-j} 嵌套展开，满分清零" },
    { cls: "AtkCRLF", cwe: "CWE-113", attck: "T1190", n: 4, tp: 4, fn: 0, recall: 100.00, fnr: 0.00, exact: 100.00, group: "core", noteEn: "Covers path-prefix /%0D%0ASet-Cookie: splitting", noteZh: "覆盖逆序与路径前缀 /%0D%0ASet-Cookie: 响应拆分" },
    { cls: "AtkPathTraversal", cwe: "CWE-22", attck: "T1083", n: 481, tp: 478, fn: 3, recall: 99.38, fnr: 0.62, exact: 85.24, group: "core", noteEn: "Double URL, overlong UTF-8 & %-less ..2f mutations", noteZh: "覆盖双重 URL 编码、UTF-8 超长编码与无 % 变形 ..2f" },
    { cls: "AtkSSTI", cwe: "CWE-1336", attck: "T1190", n: 156, tp: 152, fn: 4, recall: 97.44, fnr: 2.56, exact: 57.69, group: "core", noteEn: "Jinja2/Twig/Freemarker/SpEL reflection & math probes", noteZh: "覆盖 Jinja2/Twig/Freemarker/SpEL 反射链与算术探针" },
    { cls: "AtkSSRF", cwe: "CWE-918", attck: "T1190", n: 74, tp: 71, fn: 3, recall: 95.95, fnr: 4.05, exact: 87.84, group: "core", noteEn: "Cloud IMDSv1/v2, octal/hex/IPv6-mapped loopback hosts", noteZh: "覆盖云元数据端点与八进制/十六进制/IPv6 映射环回地址" },
    { cls: "AtkXSS", cwe: "CWE-79", attck: "T1059.007", n: 442, tp: 423, fn: 19, recall: 95.70, fnr: 4.30, exact: 93.21, group: "core", noteEn: "Tag breakouts, arbitrary on[a-z]+= handlers, SVG/MathML", noteZh: "覆盖标签逃逸、任意内联 on[a-z]+= 事件与命名空间脚本" },
    { cls: "AtkOpenRedirect", cwe: "CWE-601", attck: "T1566.002", n: 80, tp: 73, fn: 7, recall: 91.25, fnr: 8.75, exact: 35.00, group: "core", noteEn: "//evil, /\\evil, fullwidth slash & @ authority spoofing", noteZh: "覆盖 //evil、/\\evil、全角斜杠与 @ 权威域欺骗" },
    { cls: "AtkCodeWebShell", cwe: "CWE-94", attck: "T1505.003", n: 40, tp: 35, fn: 5, recall: 87.50, fnr: 12.50, exact: 80.00, group: "tail", noteEn: "5 misses are bare benign PHP function names (strip_tags())", noteZh: "剩余 5 条为孤立无害函数名（如 strip_tags()）" },
    { cls: "AtkNoSQLiLDAPi", cwe: "CWE-943", attck: "T1190", n: 8, tp: 7, fn: 1, recall: 87.50, fnr: 12.50, exact: 87.50, group: "tail", noteEn: "MongoDB $ne/$where/$regex & LDAP filter injection", noteZh: "覆盖 MongoDB $ne/$where/$regex 与 LDAP 过滤器注入" },
    { cls: "AtkSQLi", cwe: "CWE-89", attck: "T1190", n: 194, tp: 169, fn: 25, recall: 87.11, fnr: 12.89, exact: 85.57, group: "tail", noteEn: "Misses are <=7B bare SecLists fuzz words (e.g. \"like\")", noteZh: "未报项主要为 SecLists 中无语法上下文的极短词（如 \"like\"）" },
    { cls: "AtkXXE", cwe: "CWE-611", attck: "T1190", n: 50, tp: 41, fn: 9, recall: 82.00, fnr: 18.00, exact: 76.00, group: "tail", noteEn: "Misses are plain XML prologs lacking <!ENTITY / SYSTEM", noteZh: "未报项主要为不含 <!ENTITY / SYSTEM 的纯 XML 声明头" },
    { cls: "AtkCMDi", cwe: "CWE-78", attck: "T1059", n: 123, tp: 96, fn: 27, recall: 78.05, fnr: 21.95, exact: 50.41, group: "tail", noteEn: "Misses are delimiter-free format-string fuzzers (%g%g%g)", noteZh: "未报项集中于无管道/分隔符的纯模糊字典串（如 %g%g%g）" },
    { cls: "AtkDeserialization", cwe: "CWE-502", attck: "T1190", n: 19, tp: 13, fn: 6, recall: 68.42, fnr: 31.58, exact: 63.16, group: "tail", noteEn: "+52.6pp vs v0.2.3; 6 misses are bare java.lang.Object names", noteZh: "较 v0.2.3 (+52.6pp) 大幅跃升；余 6 条为 java.lang.Object 类名" },
    { cls: "AtkPromptInjection", cwe: "CWE-1427", attck: "T1059", n: 29, tp: 13, fn: 16, recall: 44.83, fnr: 55.17, exact: 17.24, group: "tail", noteEn: "Pure narrative roleplay prose without override anchors", noteZh: "不含指令覆盖锚点的纯自然语言故事/角色扮演文本" }
  ];

  const TRIAGE_TIERS = [
    { tier: "T4_Critical", gate: "Credibility ≥ 0.90", oodPrec: "99.94% (1,572 TP : 1 FP)", fdr: "0.06%", wildPrec: "100.00% (0 FP)", policyEn: "Direct P0 SOC alert; eligible for joint rule/EdgeGuard block", policyZh: "极高确定性：直通 P0 实时告警，可联动精确规则或 EdgeGuard 阻断" },
    { tier: "T3_High", gate: "[0.80, 0.90)", oodPrec: "97.06% (T3+T4 cuts 84.25% FP)", fdr: "2.94%", wildPrec: "99.72%", policyEn: "Primary high-confidence triage queue + EdgeGuard high-weight score", policyZh: "主力高可信分诊池：优先告警审计，计入 EdgeGuard 高权重累计分" },
    { tier: "T2_Review", gate: "[0.55, 0.80) & Atk≥0.60", oodPrec: "68.2% – 78.1%", fdr: "21.9–31.8%", wildPrec: "98.20%", policyEn: "Gray-zone correlation: confirm with HTTP 500 / echo / param loc", policyZh: "灰区复核池：叠加 HTTP 响应状态码/报错回显二次确认，不单独阻断" },
    { tier: "T1_LowNoise", gate: "< 0.55 or Atk < 0.60", oodPrec: "< 71% (90.6% weak collision)", fdr: "Silent", wildPrec: "—", policyEn: "Silent telemetry: store 128B SQ8 vector for offline ClusterAndTag2x", policyZh: "静默遥测池：仅落盘 128B SQ8 量化向量供 ClusterAndTag2x 离线聚簇" }
  ];

  // 1 -> 20 Core Scaling on Apple M1 Ultra (16P + 4E = 20 logical cores)
  const CORE_SCALING = [
    { cores: 1, label: "1 Core", qps: 95850, ns: 10433, qpsSpd: 1.00, cleanMB: 90.08, cleanGbps: 0.72, cleanSpd: 1.00, bombMB: 177.46, bombGbps: 1.42, bombSpd: 1.00, floodMB: 86.35, floodGbps: 0.69, floodSpd: 1.00 },
    { cores: 2, label: "2 Cores", qps: 188537, ns: 5304, qpsSpd: 1.97, cleanMB: 182.06, cleanGbps: 1.46, cleanSpd: 2.02, bombMB: 344.10, bombGbps: 2.75, bombSpd: 1.94, floodMB: 170.78, floodGbps: 1.37, floodSpd: 1.98 },
    { cores: 4, label: "4 Cores", qps: 368596, ns: 2713, qpsSpd: 3.85, cleanMB: 357.72, cleanGbps: 2.86, cleanSpd: 3.97, bombMB: 695.96, bombGbps: 5.57, bombSpd: 3.92, floodMB: 337.19, floodGbps: 2.70, floodSpd: 3.90 },
    { cores: 8, label: "8 Cores", qps: 727802, ns: 1374, qpsSpd: 7.59, cleanMB: 705.92, cleanGbps: 5.65, cleanSpd: 7.84, bombMB: 1359.71, bombGbps: 10.88, bombSpd: 7.66, floodMB: 667.17, floodGbps: 5.34, floodSpd: 7.73 },
    { cores: 16, label: "16P Cores", qps: 1352082, ns: 739.6, qpsSpd: 14.11, cleanMB: 1345.40, cleanGbps: 10.76, cleanSpd: 14.94, bombMB: 2528.26, bombGbps: 20.23, bombSpd: 14.25, floodMB: 1288.58, floodGbps: 10.31, floodSpd: 14.92 },
    { cores: 20, label: "20 (16P+4E)", qps: 1340483, ns: 746.0, qpsSpd: 13.99, cleanMB: 1399.60, cleanGbps: 11.20, cleanSpd: 15.54, bombMB: 2731.21, bombGbps: 21.85, bombSpd: 15.39, floodMB: 1379.48, floodGbps: 11.04, floodSpd: 15.98 }
  ];

  const SINGLE_CORE_OPS = [
    { op: "EdgeGuardShortCircuitDDoS", descEn: "Quarantined DDoS IP instant cutoff", descZh: "已隔离 DDoS 攻击源零分配极速短路", m1Lat: "42.73 ns", m1Tput: "23.40M QPS/core", xeonLat: "~127 ns (2c)", xeonTput: "~7.87M QPS", alloc: "0 B/op · 0 allocs/op", nsVal: 0.043, zeroAlloc: true },
    { op: "CascadeFunnelFastScalar", descEn: "Clean numeric / UUID / hex scalar gate (0 CGO)", descZh: "纯数字 / UUID / Hex 标量零 CGO 快速门控", m1Lat: "1.84 µs", m1Tput: "543k QPS/core", xeonLat: "3.45 µs", xeonTput: "290k QPS/core", alloc: "0 B/op · 0 allocs/op", nsVal: 1.84, zeroAlloc: true },
    { op: "Predict2xFastZeroAlloc", descEn: "128d 27-class transposed sparse MLP + prototype", descZh: "纯 128d 27 类列主序稀疏混合 MLP + 多原型推理", m1Lat: "4.59 µs", m1Tput: "218k QPS/core", xeonLat: "10.23 µs", xeonTput: "97.8k QPS/core", alloc: "0 B/op · 0 allocs/op", nsVal: 4.59, zeroAlloc: true },
    { op: "Predict2xRichExplain", descEn: "Full TopK + whitebox TopDrivers + CN brief", descZh: "全量 TopK + 白盒贡献因子 TopDrivers + 中文解释", m1Lat: "6.89 µs", m1Tput: "145k QPS/core", xeonLat: "17.15 µs", xeonTput: "58.3k QPS/core", alloc: "2,080 B · 18 allocs", nsVal: 6.89, zeroAlloc: false },
    { op: "Short512EmbedAndPredictFast", descEn: "End-to-end Teddy+MVS embed + 27-class inference", descZh: "端到端 Teddy+MVS 向量化 + 128d 27 类零分配推理", m1Lat: "10.41 µs", m1Tput: "96,025 QPS/core", xeonLat: "22.60 µs", xeonTput: "44,248 QPS/core", alloc: "0 B/op · 0 allocs/op", nsVal: 10.41, zeroAlloc: true },
    { op: "DissectHTTPFlow2x128", descEn: "Zero-copy HTTP parser + multi-location param vectors", descZh: "HTTP 报文零拷贝拆解 + 全位置参数套娃向量化", m1Lat: "24.39 µs", m1Tput: "41.0k flows/s", xeonLat: "54.51 µs", xeonTput: "18.3k flows/s", alloc: "14.8 KB · 75 allocs", nsVal: 24.39, zeroAlloc: false },
    { op: "AnalyzeHTTPFullFlow", descEn: "Full HTTP params + Req/Resp/Traffic 3-model triage", descZh: "HTTP 全参数精判 + Req/Resp/Traffic 三模型联合归因", m1Lat: "70.74 µs", m1Tput: "14.1k flows/s", xeonLat: "122.9 µs", xeonTput: "8.14k flows/s", alloc: "35.4 KB · 203 allocs", nsVal: 70.74, zeroAlloc: false },
    { op: "Streaming64KDenseAttackTopN", descEn: "64KB high-density exploit bomb Top-3 early bailout", descZh: "64KB 高密攻击炸弹 L1d 流式扫描 Top-3 饱和早退", m1Lat: "369.3 µs", m1Tput: "177.5 MB/s (1.42G)", xeonLat: "~775 µs", xeonTput: "~84 MB/s (675M)", alloc: "1,792 B · 1 alloc", nsVal: 369.3, zeroAlloc: false },
    { op: "Streaming64KClean", descEn: "64KB production .min.js full zero-truncation scan", descZh: "64KB 生产级 .min.js 零截断流式全扫 + 体裁推理", m1Lat: "727.6 µs", m1Tput: "90.1 MB/s (721M)", xeonLat: "~1,320 µs", xeonTput: "~50 MB/s (406M)", alloc: "0 B/op · 0 allocs/op", nsVal: 727.6, zeroAlloc: true }
  ];

  const DIM_TIERS = [
    { tier: "PVec (Vec64)", range: "[0..23]", kind: "whitebox (24d)", sq8: "64 B", descEn: "Byte morphology, Shannon entropy, bracket/quote balance, encoding depth (%XX/\\u/&#/Base64)", descZh: "字节形态统计、香农熵、括号/引号对称度、多层编码深度 (%XX/\\u/&#/Base64)" },
    { tier: "PVec (Vec64)", range: "[24..39]", kind: "whitebox (16d)", sq8: "64 B", descEn: "16 core attack-family operator-chain depths (SQLi/XSS/CMDi/LFI/SSTI/SSRF/Deser/JNDI/XXE/...)", descZh: "16 大核心攻击家族 Ragel 算子链推进深度 (SQLi/XSS/CMDi/LFI/SSTI/SSRF/反序列化/JNDI 等)" },
    { tier: "PVec (Vec64)", range: "[40..47]", kind: "greybox (8d)", sq8: "64 B", descEn: "8×36 Paley Hadamard orthogonal projection of 12×12 operator transition bigrams", descZh: "12×12 语法算子状态转移矩阵的 8×36 Paley Hadamard 正交频谱投影" },
    { tier: "PVec (Vec64)", range: "[48..63]", kind: "opaque (16d)", sq8: "64 B", descEn: "Signed 3/4-gram feature-hashing sketch for zero-day & clustering similarity", descZh: "带符号 3/4-gram 局部字符哈希全息指纹（支撑未知变种聚类相似性）" },
    { tier: "PVec2x (128d)", range: "[64..75]", kind: "whitebox (12d)", sq8: "128 B", descEn: "Fine-grained exploit sub-primitives (UNION/time-blind/error SQLi, DOM/event XSS, Fastjson/Pickle)", descZh: "细分漏洞子原语（联合/时间盲注/报错 SQLi、事件/DOM XSS、Fastjson/PHP/Pickle 反序列化）" },
    { tier: "PVec2x (128d)", range: "[76..87]", kind: "whitebox+sketch", sq8: "128 B", descEn: "6 high-precision benign suppressors (.min.js, Markdown fence, prose, regex/config) + token sketch", descZh: "6 维高精度良性体裁抑制器（.min.js、围栏代码块、自然散文、正则/配置）+ 抗碰撞词元指纹" },
    { tier: "PVec2x (128d)", range: "[88..127]", kind: "whitebox+sketch", sq8: "128 B", descEn: "HTTP bilateral context: param location, method/path risk, UA/auth, status/MIME, SQL/stack/uid= echo", descZh: "HTTP 双向交互上下文：参数位置、路径敏感探针、UA/鉴权、响应膨胀比、报错堆栈与 uid= 命令回显" },
    { tier: "PVec4x (256d)", range: "[128..191]", kind: "whitebox+grey", sq8: "256 B", descEn: "L4 TCP micro-fragmentation, Slowloris, TLS/JA3/DGA entropy, C2 beacon jitter, NDR high-freq fuzzer", descZh: "L4 TCP 微小分片绕过、慢速连接、TLS 指纹与 DGA 熵、C2 心跳周期抖动、NDR 高频爆破源锁定" },
    { tier: "PVec4x (256d)", range: "[192..255]", kind: "opaque (64d)", sq8: "256 B", descEn: "High-capacity multi-scale skip-gram orthogonal sketch for low-collision family clustering", descZh: "64 维高容量多尺度跳字正交全息 Sketch（大规模未知攻击家族低碰撞无监督聚类）" }
  ];

  // ---------------------------------------------------------------------------
  // 2. Bilingual Chart Labels & Theme Token Helpers
  // ---------------------------------------------------------------------------
  const STR = {
    en: {
      p1TitleA: "Single-Pass Wire-Speed Matryoshka Security Vector Pipeline (Teddy SIMD + Glushkov MVS + Sparse MLP)",
      p1TitleB: "Four-Dimension Anti-Overfitting Verification, Wild OOD Audit & Multi-Core Scaling Protocol",
      fig2PanelA: "8 Full-Stack Models · Zero-Overlap Holdout Macro-F1 (0.00% FPR)",
      fig2PanelB: "wild_holdout Complex Benign Specificity (100% − FPR) & Anti-Smuggling",
      fig3PanelA: "Unseen Wild Threat Recall vs FNR by Family (wild_holdout · N = 1,709)",
      fig3PanelB: "31,822 External OOD 4-Tier Triage & 5–48KB Long-Doc Needle Localization",
      fig4PanelA_qps: "Short-Payload End-to-End Throughput Scaling (1 → 20 Cores · 0 allocs/op)",
      fig4PanelA_gbps: "64KB Document Streaming Bandwidth Scaling (1 → 20 Cores · Gbps)",
      fig4PanelB: "Single-Core Operation Latency Ladder (Apple M1 Ultra vs Xeon 2.3GHz)",
      fig5PanelA: "Algorithmic Ablation: Twin gateDB (36.9×) & Top-N Bomb Early-Bailout",
      fig5PanelB: "EdgeGuard Anti-DDoS Bomb Quarantine (244× CPU Drop · ~320 KB Fixed RAM)"
    },
    zh: {
      p1TitleA: "单遍线速安全套娃向量与非阻断分诊管线（Fat Teddy SIMD + Glushkov MVS + 列主序稀疏 MLP）",
      p1TitleB: "四维防过拟合盲测、野生复杂语料误报审计与 1→20 核线性扩展验证协议",
      fig2PanelA: "全栈 8 个维度模型 · 零模板重叠 Holdout Macro-F1（0.00% 误报率）",
      fig2PanelB: "wild_holdout 真实复杂业务负样本特异度（100% − FPR）与反夹带拦截",
      fig3PanelA: "wild_holdout 14 大未见真实攻击家族检出率 vs 漏报率（N = 1,709）",
      fig3PanelB: "31,822 条外部 OOD 四级可信分诊漏斗与 5–48KB 长文非围栏字节定位",
      fig4PanelA_qps: "短载荷端到端向量化+推理多核吞吐扩展（1 → 20 核 · 0 allocs/op）",
      fig4PanelA_gbps: "64KB 超长文档/代码流式扫描多核线速带宽（1 → 20 核 · Gbps）",
      fig4PanelB: "单核核心操作延迟阶梯对比（Apple M1 Ultra vs Intel Xeon 2.3GHz）",
      fig5PanelA: "底层算法消融：双生 gateDB（36.9× 抗洪泛加速）与 Top-N 饱和早退",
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
  <text x="222" y="199" class="svg-sub">44+ chains · 12×12 Paley spectrum</text>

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
  <text x="474" y="105" class="svg-val" style="fill:${C.blue}">PVec2x (128d · 128B SQ8)</text>
  <text x="698" y="105" text-anchor="end" class="svg-sub">[64..127] Benign Supp + HTTP</text>

  <!-- Inner 64d box -->
  <rect x="474" y="114" width="222" height="74" rx="2" fill="${C.tSoft}" stroke="${C.teal}" stroke-width="1.3"/>
  <text x="484" y="133" class="svg-val" style="fill:${C.teal}">PVec / Vec64 (64d · 64B SQ8)</text>
  <text x="484" y="150" class="svg-tick">[0..39] 40d Whitebox + 16 Families</text>
  <text x="484" y="166" class="svg-tick">[40..63] 8d Paley + 16d N-gram</text>

  <!-- Col 4: Non-Blocking Triage, EdgeGuard & Clustering -->
  <rect x="756" y="32" width="236" height="86" rx="3" fill="${C.tSoft}" stroke="${C.teal}" stroke-width="1.2"/>
  <text x="768" y="51" class="svg-axis-label" style="fill:${C.teal}">${isZh ? "稀疏转置 MLP+原型 (0 alloc)" : "Sparse MLP + Prototypes (0 alloc)"}</text>
  <text x="768" y="68" class="svg-tick">287.7 KB (5 models) · 4.59 µs 128d</text>
  <text x="768" y="84" class="svg-tick">61 classes · CWE + CN Whitebox</text>
  <text x="768" y="100" class="svg-tick">T4_Critical..T1 Non-Blocking Triage</text>

  <rect x="756" y="130" width="236" height="90" rx="3" fill="${C.paper}" stroke="${C.crimson}" stroke-width="1.1"/>
  <text x="768" y="149" class="svg-axis-label" style="fill:${C.crimson}">${isZh ? "EdgeGuard 隔离 & 在线自演进" : "EdgeGuard & Online Evolution"}</text>
  <text x="768" y="166" class="svg-tick">64-shard × 4-way (~320 KB RAM)</text>
  <text x="768" y="182" class="svg-tick">Bomb quarantine → 42.7 ns cutoff</text>
  <text x="768" y="198" class="svg-tick">&lt;1 ms LearnIncremental + Clustering</text>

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
  <text x="18" y="298" class="svg-val" style="fill:${C.teal}">D1 · ${isZh ? "零模板泄漏 Holdout" : "Zero-Overlap Holdout"}</text>
  <text x="18" y="316" class="svg-tick">8 models · 61 classes (idx%4==3)</text>
  <text x="18" y="332" class="svg-tick">0.00% Benign &amp; Hard-Neg FPR</text>
  <text x="18" y="350" class="svg-sub">${isZh ? "128d F1=0.9877 · 256d F1=0.9955" : "128d F1=0.9877 · 256d F1=0.9955"}</text>

  <rect x="258" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.crimson}" stroke-width="1.1"/>
  <text x="268" y="298" class="svg-val" style="fill:${C.crimson}">D2 · ${isZh ? "野生复杂负例与反夹带" : "Wild Benign & Anti-Smuggle"}</text>
  <text x="268" y="316" class="svg-tick">1,845 wild (.min.js/code/blogs)</text>
  <text x="268" y="332" class="svg-tick">0.38% FPR (7/1,845) · 70/70 rules</text>
  <text x="268" y="350" class="svg-sub">${isZh ? "32/32 规则外壳夹带攻击 100% 拦截" : "32/32 rule-wrapper smuggling caught"}</text>

  <rect x="508" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.blue}" stroke-width="1.1"/>
  <text x="518" y="298" class="svg-val" style="fill:${C.blue}">D3 · ${isZh ? "未见攻击与长文字节定位" : "Wild Recall & Long-Doc Loc"}</text>
  <text x="518" y="316" class="svg-tick">1,709 unseen attacks → 92.69% TP</text>
  <text x="518" y="332" class="svg-tick">5–48KB needle offset → 97.00%</text>
  <text x="518" y="350" class="svg-sub">${isZh ? "31.8K OOD T4 精确率 99.94%" : "31.8K OOD T4 precision 99.94%"}</text>

  <rect x="758" y="278" width="234" height="94" rx="3" fill="${C.paper}" stroke="${C.ochre}" stroke-width="1.1"/>
  <text x="768" y="298" class="svg-val" style="fill:${C.ochre}">D4 · ${isZh ? "1→20 核零分配线速扩展" : "1→20 Core Zero-Alloc Scale"}</text>
  <text x="768" y="316" class="svg-tick">1.35M QPS (16c, 14.11×, 0 alloc)</text>
  <text x="768" y="332" class="svg-tick">11.2–21.85 Gbps 64KB streaming</text>
  <text x="768" y="350" class="svg-sub">${isZh ? "42.7 ns 单核 DDoS 短路 · -race 全绿" : "42.7 ns DDoS cutoff · -race verified"}</text>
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
    const topM = 40, rowH = 30;
    const h = 324;

    // Panel a: 8 Full-Stack Models Macro-F1 (95% - 100% zoomed scientific axis)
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

    // Panel b: Wild Benign Specificity (98% - 100%) + 32/32 Anti-Smuggling Callout
    const pBLeft = 696, pBW = 210, bRowH = 28;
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
      const col = d.fp === 0 ? C.teal : d.fpr < 0.5 ? C.blue : C.ochre;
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
    out += `<text x="526" y="${by + 17}" class="svg-val" style="fill:${C.crimson}">${isZh ? "总体野生误报率 0.38% (7/1,845) · 反外壳夹带对抗测试 32 / 32 (100% 检出)" : "Overall Wild FPR 0.38% (7/1,845) · Anti-Smuggling Red-Team 32 / 32 (100% Caught)"}</text>`;
    out += `<text x="526" y="${by + 33}" class="svg-sub">${isZh ? "封堵 Suricata 提前闭合 )、SecRule 引号后拼接 &&、YARA 提前闭合 } 与 ^alert(1+1)$ 正则伪装绕过" : "Blocks early Suricata ), SecRule trailing &&, YARA early }, and unescaped ^alert(1+1)$ regex wrappers"}</text>`;

    el.innerHTML = `<svg viewBox="0 0 1000 ${h}" role="img" aria-label="Holdout Macro-F1 and Wild Benign False Positive Audit">${out}</svg>`;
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
    const xMean = scaleX(92.69);
    out += `<line x1="${xMean.toFixed(1)}" y1="${topM - 6}" x2="${xMean.toFixed(1)}" y2="${topM + rows.length * rowH + 2}" stroke="${C.crimson}" stroke-width="1.2" stroke-dasharray="3 3"/>`;
    out += `<text x="${(xMean - 4).toFixed(1)}" y="${topM - 8}" text-anchor="end" class="svg-tick" style="fill:${C.crimson};font-weight:700">${isZh ? "总检出 92.69%" : "Overall 92.69%"}</text>`;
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

    // Panel b: 4-Tier Non-Blocking Triage Funnel + Long-Doc Needle Localization
    const bx = 602, bw = 390;
    out += `<line x1="584" y1="8" x2="584" y2="${h - 8}" stroke="${C.light}" stroke-width="1"/>`;
    out += `<text x="${bx}" y="16" class="svg-panel-label">b</text>`;
    out += `<text x="${bx + 18}" y="16" class="svg-title">${t("fig3PanelB")}</text>`;

    const funnel = [
      { t: "T4_Critical (≥ 0.90)", p: 99.94, col: C.crimson, bg: cssVar("--crimson-soft"), m1: isZh ? "31.8K OOD 精确率 99.94% (1,572 TP : 1 FP · FDR 0.06%)" : "31.8K OOD Precision 99.94% (1,572 TP : 1 FP · FDR 0.06%)", m2: isZh ? "wild_holdout 精确率 100.00% (0 FP) → 直通 P0 告警" : "wild_holdout Precision 100.00% (0 FP) → Direct P0 alert" },
      { t: "T3_High ([0.80, 0.90))", p: 97.06, col: C.teal, bg: cssVar("--teal-soft"), m1: isZh ? "OOD 精确率 97.06% · T3+T4 过滤掉 84.25% 灰区误报" : "OOD Precision 97.06% · T3+T4 suppresses 84.25% gray-zone FPs", m2: isZh ? "wild_holdout 精确率 99.72% → 主力 SOC 分诊 + EdgeGuard 计分" : "wild_holdout Precision 99.72% → Primary SOC triage + EdgeGuard" },
      { t: "T2_Review & T1_LowNoise", p: 74.0, col: C.blue, bg: cssVar("--cerulean-soft"), m1: isZh ? "T2 [0.55, 0.80) 结合 HTTP 500/回显复核；T1 静默存 128B SQ8" : "T2 [0.55, 0.80) correlates HTTP 500/echo; T1 stores 128B SQ8", m2: isZh ? "避免对孤立 \"like\" / java.lang.Object 短词硬阻断误伤正常业务" : "Prevents bare \"like\" / java.lang.Object words from breaking prod" }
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
    out += `<text x="${bx + 12}" y="${ly + 38}" class="svg-tick" style="fill:${C.teal};font-weight:700">${isZh ? "威胁检出 96.00% (192/200) · 字节区间 [ByteStart, ByteEnd) 命中 97.00% (194/200)" : "Threat Detection 96.00% (192/200) · Exact [ByteStart, ByteEnd) Hit 97.00% (194/200)"}</text>`;
    out += `<text x="${bx + 12}" y="${ly + 56}" class="svg-sub">${isZh ? "消灭传统 ONNX/BERT 1024B 头部截断盲区，同时忽略 ``` 围栏内安全教学示例" : "Eliminates 1024B BERT/ONNX truncation blind spots while ignoring fenced ``` PoC blocks"}</text>`;

    el.innerHTML = `<svg viewBox="0 0 1000 ${h}" role="img" aria-label="14-family unseen attack recall and 4-tier triage">${out}</svg>`;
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
          ["Intel Xeon 2.3GHz (1c)", d.xeonLat + " (" + d.xeonTput + ")"],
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
        title: isZh ? "2 · 64KB 高密攻击炸弹流式扫描 (AnalyzeDocumentTopN)" : "2 · 64KB High-Density Exploit Bomb Scan (AnalyzeDocumentTopN)",
        beforeLbl: isZh ? "全文档强制跑完 (1c)" : "Full exhaustive scan (1c)", beforeVal: "87.7 MB/s (746 µs)", beforeW: 145,
        afterLbl: isZh ? "Top-3 饱和标记炸弹早退 (1c)" : "Top-3 saturation early bailout (1c)", afterVal: "177.5 MB/s (369 µs · 2.02×)", afterW: 294, col: C.teal
      },
      {
        title: isZh ? "3 · 128d 27 类混合 MLP+多原型矩阵乘 (PredictFast2x)" : "3 · 128d 27-Class Hybrid MLP + Multi-Prototype MatMul",
        beforeLbl: isZh ? "常规行主序稠密乘加 (128 cols)" : "Dense row-major MatMul (128 cols)", beforeVal: "100% MACs", beforeW: 260,
        afterLbl: isZh ? "列主序 w1T/protoColT 零列跳过" : "Column-major w1T/protoColT skip-zero", afterVal: "15–25% MACs (4.59 µs · 0 alloc)", afterW: 58, col: C.blue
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
      out += `<text x="${Math.min(410, 202 + ab.afterW)}" y="${y + 51}" class="svg-tick" style="fill:${ab.col};font-weight:700">${ab.afterVal}</text>`;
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
    out += `<text x="${bx + 12}" y="175" class="svg-tick" style="font-weight:700">1-Core: 42.73 ns/op (23.4M QPS)  |  20-Core Same Hot IP: 207.2 ns/op (4.83M QPS)</text>`;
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

    // Table 1: 8 Full-Stack Models Holdout
    const tModels = document.getElementById("tbl-models-body");
    if (tModels) {
      let html = HOLDOUT_MODELS.map(function (d) {
        const cls = d.tier === "core" ? "wave-known" : d.tier === "256d" ? "wave-w3" : d.tier === "http" ? "wave-w1" : "wave-w2";
        return `<tr>
          <td><code>${d.name}</code> <span class="wave-badge ${cls}">${d.badge}</span></td>
          <td class="num-col">${d.classes}</td>
          <td class="num-col">${fmtInt(d.train)} / ${fmtInt(d.evalN)}</td>
          <td class="num-col">${d.acc.toFixed(2)}%</td>
          <td class="num-col col-hi">${(d.macroF1 / 100).toFixed(4)}</td>
          <td class="num-col col-ok">${d.fpr}</td>
          <td class="num-col col-ok">${d.hardFpr}</td>
          <td class="num-col">${d.bytes}</td>
        </tr>`;
      }).join("");
      html += `<tr class="row-total">
        <td>${isZh ? "内置 5 个生产 .svmodel 制品合计 (61 类全栈标签)" : "5 Embedded Production .svmodel Artifacts Combined (61 Classes)"}</td>
        <td class="num-col">61</td>
        <td class="num-col">7,810 / 1,733</td>
        <td class="num-col col-ok">98.77–100%</td>
        <td class="num-col col-hi">0.9877–1.00</td>
        <td class="num-col col-ok">0.00% (0/1,006)</td>
        <td class="num-col col-ok">0.00% (0/166)</td>
        <td class="num-col col-hi">287.7 KB</td>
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
        <td>${isZh ? "wild_holdout 真实复杂业务负样本合计" : "wild_holdout Unseen Complex Benign Subtotal"}</td>
        <td class="num-col">1,845</td>
        <td class="num-col">7</td>
        <td class="num-col col-ok">0.38%</td>
        <td><code>Tier=T0_Benign</code></td>
        <td>${isZh ? "99.62% 特异度 · 零训练模板接触" : "99.62% specificity · zero overlap with trainer"}</td>
      </tr>
      <tr class="row-total">
        <td>${isZh ? "红队反夹带对抗载荷 (Suricata/SecRule/YARA/Regex 外壳伪装)" : "Red-Team Wrapper Anti-Smuggling Adversarial Suite"}</td>
        <td class="num-col">32</td>
        <td class="num-col col-ok">32 / 32 TP</td>
        <td class="num-col col-hi">100.0% Recall</td>
        <td><code>IsAttack=true</code></td>
        <td>${isZh ? "0 绕过 · 引号感知括号深度校验阻止规则外壳洗白攻击" : "0 bypasses · quote-aware depth check blocks wrapper laundering"}</td>
      </tr>`;
      tFpr.innerHTML = html;
    }

    // Table 3: 14-Family Wild Recall & FNR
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
        <td class="num-col col-ok">192 (194 loc)</td>
        <td class="num-col">8 (6 loc)</td>
        <td class="num-col col-ok">96.0% / 97.0%</td>
        <td class="num-col">4.00%</td>
        <td>${isZh ? "精确返回异常段落字节偏移 [ByteStart, ByteEnd)" : "Returns exact [ByteStart, ByteEnd) byte span"}</td>
      </tr>
      <tr class="row-total">
        <td colspan="2">${isZh ? "wild_holdout 14 大真实攻击家族总计" : "wild_holdout All 14 Unseen Attack Families Total"}</td>
        <td class="num-col">1,709</td>
        <td class="num-col col-ok">1,584</td>
        <td class="num-col">125</td>
        <td class="num-col col-hi">92.69%</td>
        <td class="num-col">7.31%</td>
        <td>${isZh ? "余 125 条短模糊词由 EdgeGuard 会话滑窗 + 256d NDR 锁定" : "Remaining bare fuzz words caught at session layer by EdgeGuard"}</td>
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
