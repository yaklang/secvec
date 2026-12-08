# secvec (v0.2.3)

`secvec`（`github.com/yaklang/secvec`）是一个**基于 [`github.com/yaklang/minirehs`](https://github.com/yaklang/minirehs)（C99 16-bucket Fat Teddy SIMD + Glushkov 位并行 `BackendMVS` + Go 原生 `minirehs/ragel` 算子链组合子编译器）、单协程确定性串行执行、高可解释**的安全载荷、长文档、HTTP 交互与底层传输流量向量化（Security Embedding）及轻量级**非阻断风险评分 / 告警分诊 / 边缘旁路防 DDoS 熔断 / 聚类**引擎。

它无需任何深度学习或外部推理框架（无 ONNX / Python 运行时，仅在 `CGO_ENABLED=1` 下静态编译链接 `minirehs` 与 `go-pcre2-lite`），定位为**MITM 代理审计、WAF/NDR 旁路观测（Observability）、告警优先级排序与无监督样本聚类底座**，将任意长度参数/长文档 Payload、HTTP Request/Response 双向报文及 L4/TLS/DNS/会话时序遥测统一编码进**协议栈三层嵌套套娃向量空间**：

$$\text{PVec}(64) \subset \text{PVec2x}(128) \subset \text{PVec4x}(256)$$

支持**单遍 L1d 流式 + `Top-N` 饱和分段扫描（`SplitSegments` + `AnalyzeDocumentTopN`）、高密对抗 Payload 自检与边缘旁路防 DDoS IP 隔离器（`EdgeGuard`）、单遍编译态算子链深度与正交转移频谱、多分辨率串行漏斗（`CascadeFunnel`）、上下文消误报、CWE / MITRE ATT&CK 中文概率直读与按需战术生成、纯 Go 模型训练与动态升降级（`Downgrade`/`Upgrade`）、`.svmodel`（v2/v1 兼容）导出重载、免重训小样本增量学习以及无监督自动聚类打标**。

---

## 架构定位与适用边界（非阻断风险评分 / 告警分诊 / 向量检索与聚类引擎）

> [!IMPORTANT]
> **`secvec` 的核心定位是“非阻断（Non-Blocking）”可解释安全向量化、连续风险评分、告警富化分诊与无监督聚类引擎，而非单凭单一 `IsAttack` 布尔阈值的独立线上硬阻断（Hard-Blocking）WAF/IPS。**

- **推荐生产用法**：
  1. **旁路风险评分与告警优先级分诊（Triage & Prioritization）**：结合 `Predict2x()` / `PredictFast2x()` 的连续 `Confidence`、同类族 `Probs`、`IsOOD` 拒识标志与白盒 Top 贡献维度（`TopDrivers`），将海量 WAF/API/Agent 日志按真实威胁置信度分层降噪或自动聚类（`ClusterAndTag`）。
  2. **参数/长文段落级精准定位（Attribution & Enrichment）**：消费 `AnalyzeHTTP()` 的分位置 `ParamHits`（`Query` / `Cookie` / `Header` / `Body` / `JSON Key`）与 `AnalyzeDocumentTopN()` 返回的 `Top-N` 非围栏异常段落字节区间 `Findings`（`[ByteStart, ByteEnd)` + `DominantChain`），辅助下游精确规则或人工审计快速聚焦。
  3. **边缘 WAF 旁路防 DDoS IP 画像与控制面上报（`EdgeGuard`）**：利用固定内存分片的 `EdgeGuard` 在首次捕获 `64KB` 高密对抗炸弹（`HighDensityBomb`）或短窗跨 CWE 高频扫描时即刻隔离该 IP（后续 DDoS 请求 `~127 ns/op` 零分配短路），并按 `ReportCooldown` 去重上报中心 WAF 控制面协同处置。
  4. **策略联动建议**：统计分类器在复杂/混淆语料下存在固有精度边界（如纯语义 Prompt Injection、无头反序列化或合法 SQL 查询与注入句的语法重叠）；**如需触发线上阻断动作，应由策略引擎将 `secvec` 风险分、`EdgeGuard` 隔离信号、`Attacker.Score` 与精确语法解析器/规则引擎/频率限制协同判定，避免单一模型直连硬拦截。**
- **v0.2.3 / v2.2 工程加固、流式防 DDoS 与去过拟合摘要**：
  - **单遍 L1d 流式扫描 + `gateDB` 无位置存在门控 + `Top-N` 饱和截断 + `EdgeGuard` 四层防 DDoS 熔断（v0.2.3）**：引入 `WithReportLocation(false)` 纯位并行双生库 `gateDB` 配合 `512B` 微窗洪泛门控与 `AnalyzeDocumentTopN`（默认 `Top 3`），彻底消灭 `64KB` 高密攻击与部分子链重复对抗下的 C 层 `cLocs` 二次重扫（`64KB` 高密炸弹吞吐从 `29.9 Mbps` 跃升至 **`1,105.9 Mbps` [2c] / `674.8 Mbps` [1c]，提速 `36.9×`**，干净与子链洪泛流量全面稳定在 **`740 ~ 1,180+ Mbps`**，且 `wild_holdout` 精度 **0 回退**）；新增固定内存 `64` 分片 × `4` 路组相联 `EdgeGuard`，首次捕获高密炸弹即刻隔离 IP，后续高频 DDoS 请求耗时压至 **`127.0 ns/op`（`~787 万 QPS / 2 核`，`0 B/op, 0 allocs/op`）**。
  - **监督 MLP 与黑盒原型彻底解耦 + 零原语碰撞兜底**：用 `8×36` Paley Hadamard + `H16` 中心化正交矩阵重构 `syntax_rhythm [40..47]`；在 `SpacePayload` MLP 训练与推理中清零未采集 HTTP（`[88..127]`）与 `InterpOpaque`（`[48..63, 84..87, 192..255]`）列，使 MLP **100% 专注 60 维白盒 + 8 维正交灰盒信号**，同时保留 `InterpOpaque` 供原型匹配、无监督聚类（`ClusterAndTag`）与增量 OOD 扩展；叠加“零原语高确定度回退护栏”，彻底消除 SQL DDL、`traceparent` 与纯字母数字表单项的黑盒 Hash 碰撞误报。
  - **DoS 有界多窗口扫描、长重复字节流折叠与 HTTP 零分配尾兜底**：`AnalyzeDocument` 对 `<= 64KB` 全量直扫、超大输入（`> 64KB`）执行 `4×16KB` 对齐采样，并对 `>= 1KB` 单字节超长填充（如 `8KB..128KB` `'A'` 缓冲区溢出前置填充）执行带精准偏移映射的游程折叠（防止尾巴 RCE 载荷被稀释）；`extractKVQuery2x` 对超出 48 个配额的 Query 参数直接零堆分配扫描过滤。
  - **抗夹带、Tier-2 抑制器修复与 HTTP/规则盲区清零**：将 Tier-2 子原语 `[64..75]` 纳入 `suppress_prose` 的 `maxCorePrim` 守卫，修复无引号/科学计数法 `UNION SELECT` 被自然语言抑制器误消的问题；`AnalyzeFullStack` 在零参数命中时直接沿用最佳参数判决而非二次拼接池化全包向量 `fd.Vec2x`；补齐 SSI 指令（`<!--#exec`）、`getent`/`printf`/`|rev` 子命令及逆序/孤立换行 CRLF 原语，并清理硬编码捷径 `"diagnostic trace parameter"`。
  - **流/传输硬负例与零泄漏 OOD 扩充**：新增 `kube-probe` 周期健康检查、纯 5xx 上游故障、CloudFront CDN DNS 与常见 SDK（`okhttp`/`axios`/`prometheus`）区分，并融入严格去重（0 重叠）的外部 OOD 训练样本重训全部 5 个模型。

### 置信度分层与误报判别指南（`Confidence` / `AlertCredibility()` / `TriageTier()`）

在 `31,822` 条外部 OOD 盲测载荷（共产生 `11,503` 条 `IsAttack=true` 告警）与 `3,554` 条 `wild_holdout` 样本上，实测 `Confidence` 区分**真攻击 vs 误报**的 `ROC-AUC = 0.8479`（`0.80` 与 `0.90` 处存在陡峭跃迁）。可直接调用 `pred.AlertCredibility()` 与 `pred.TriageTier()` 按下表分级消费：

| 置信度分级 (`TriageTier()`) | `Confidence` / `AlertCredibility` 门槛 | 外部 OOD 真实攻击率 (Precision / 误报占比 FDR) | `wild_holdout` 真实攻击率 | 业务与运营处理建议 |
| :--- | :---: | :---: | :---: | :--- |
| **`T4_Critical`** | **`>= 0.90`** | **`99.94%`** (`1,572 TP vs 1 FP`, FDR `0.06%`) | **`100.00%`** (`161 TP / 0 FP`) | **极高可信**：几乎无误报，可直连高优 SOC 告警或联动精确规则阻断 |
| **`T3_High`** | **`[0.80, 0.90)`** | **`97.06%`** (`6,402 TP vs 194 FP`, FDR `2.94%`) | **`99.72%`** (`1,076 TP / 3 FP`) | **高可信主力区间**：与 `>=0.90` 合并即可**过滤 `84.25%`（`1,043 / 1,238`）的外部误报** |
| **`T2_Review`** | **`[0.55, 0.80)`** 且 `AttackProb >= 0.60` | **`68.2%–78.1%`**（合法 `SELECT` 查询多落在此档 `0.77`） | **`98.2%`** (`275 TP / 6 FP`) | **人工复核 / 规则二次确认区**：占全部 OOD 误报的 `71.5%`，不宜单独阻断 |
| **`T1_LowNoise`** | `< 0.55` 或 `AttackProb < 0.60` 或 `ProtoSim < 0.55` | `< 71%`（其中 `AttackProb < 0.55` 时 **`90.62%` 为误报**） | `100%`（极少命中） | **仅审计落盘 / `ClusterAndTag` 聚类**：存在多类平票碰撞，建议降噪隐藏 |

---

## 核心特性（v2 + `minirehs/ragel` 编译态架构）

- **`CGO_ENABLED=1` 单遍 SIMD/MVS 自动机引擎（有界多窗口、零 `countSubstrings` 循环）**：
  - 摒弃朴素 `1024B` 头尾截断：通过零拷贝语法感知分段器 `SplitSegments` 与 `minirehs/ragel` 单遍编译态程序，在亚毫秒内完成 `32KB` 长文档扫描（`<= 64KB` 全扫，`> 64KB` 有界 `4×16KB` 采样）；
  - 内联围栏状态门控（```` ``` ```` / `~~~` / `<code>` / `<pre>`）在同一次自动机扫描中区分**文章代码块教学示例**与**非围栏真实夹带攻击（Needle-in-a-Haystack）**，精确返回异常段落字节区间 `[ByteStart, ByteEnd)`。
- **协议栈三层套娃向量与严格前缀恒等**：
  - **`PVec` (`[64]float32`，兼容 v1 别名 `Vec64`)**：`[0..63]` L7 核心 Payload 层（含 3 遍按需 URL/HTML/JSON/Unicode/MySQL 内联注释/Log4j `${lower:...}` 展开、双路 Base64 内窥解码、44+ 条 `minirehs/ragel` 攻击算子链与 Paley/Walsh 正交转移频谱）。
  - **`PVec2x` (`[128]float32`)**：在 `PVec` 后扩展 `[64..87]` 细分漏洞子原语（含恶意 Packer/JSFuck/无字母 WebShell、原型链污染 `__proto__` 与格式化串 `%n%n`）+ **6 维高精度业务降误报抑制器（自然散文、`.min.js`/`_0x` 前端压缩混淆 JS、多语言工程源码、Markdown 技术文章与 CMS 富文本 HTML、合规 URL/邮箱、配平 JSON/签名 JWT）**，以及 `[88..127]` **HTTP 应用协议与 WAF 交互层**。
  - **`PVec4x` (`[256]float32`)**：在 `PVec2x` 后扩展 `[128..191]` **L4 传输分片/微 Chunk 拆分/TCP 慢速耗尽/TLS 指纹与 DGA 域名/C2 抖动心跳/AI 黑客推理停顿节奏/DNS 隐蔽隧道/Redis-JRMP-SMB 原生二进制魔数 + 实时 NDR 高频攻击源锁定层（`[176..183]`）**，以及 `[192..255]` **64 桶多尺度字节与跳字（Skip-gram）宽幅全息指纹**。
  - **比特级前缀恒等（Tier-Local Scaling）**：每个 64 维层块独立计算与块内定标，`p4x.To2x() == p2x`、`p2x.ToPVec() == pvec` 乃至归一化后的 `u4x.To2x() == u2x` 均满足**比特级恒等**；`pvec.Upgrade2x()` / `Upgrade4x()` 自动零填充正交子空间并将未采集协议存在掩码位置 `0`。
- **实时 WAF + NDR 攻击源归因（`FlowAnalysisReport.Attacker` —— 找出“谁在攻击”）**：自动融合 L7 载荷命中、HTTP WAF 绕过/回显闭环与 256d 会话高频遥测，在多维度下辅助识别 `WAFExploitActor`、`HighFreqScanner`、`BruteForceActor`、`WebShellImplant`、`StealthAIAgent`、`RawProtoIntruder` 等风险主体，同时保护 **50+ RPS 正常 SPA 浏览器突发、微服务纯 5xx 上游故障、周期 K8s `/healthz` 探针与 CDN DNS 解析**。
- **全透明可解释性白皮书**：哪些维度人类可直读（`whitebox`）、哪些是半可解释转移频谱（`greybox`）、哪些是机器全息指纹（`opaque`）及每一维的数学公式均完整记录在 **[`docs/DIMENSIONS.md`](./docs/DIMENSIONS.md)** 中，并由单元测试 `TestDimensionDocSync` 自动强制同步。
- **万级真实正负样本与野生盲测套件（11,033 条野生基准 + OOD 训练集）**：**[`examples/`](./examples/)** 目录内置真实生产 `.min.js` 前端包（`256B ~ 64KB`）、多语言工程源码、含漏洞示例围栏的安全技术长文、`5KB ~ 48KB` 长文夹带攻击以及 `SecLists` / `PayloadsAllTheThings` / `OWASP CRS` / `nuclei-templates` CVE 盲测集与零重叠 `external_ood_train.jsonl` 训练集，配套 5 个可直接 `CGO_ENABLED=1 go run` 的实战程序。
- **动态维度模型与套娃训练器**：
  - 支持 `64 / 128 / 256` 动态维度混合分类器（层内独立 Fisher 判别加权 + 类内多原型球面 K-Means++ + Hard-Negative Focal Loss + 套娃前缀联合正则 MLP + 温度校准）；
  - 支持 `Model.Downgrade(64)` 无损裁剪边缘极速初筛模型、`Model.Upgrade(256)` 零填充扩展高阶协议维度继续增量学习；
  - `.svmodel v2` 紧凑 Gzip + SHA-256 校验模型格式，**100% 向后兼容读取 v1 `.svmodel`**。

---

## 安装

```bash
go get github.com/yaklang/secvec
```

---

## 256 维三层套娃可解释性分布总览

> 逐维完整算法、抗绕过细节与公式推导请阅读：**[`docs/DIMENSIONS.md`（256 维可解释性标注与算法白皮书）](./docs/DIMENSIONS.md)**

| 向量类型 | 维度范围 | 覆盖协议栈层级 | 白盒直读 (`whitebox`) | 灰盒频谱 (`greybox`) | 机器指纹 (`opaque`) | 白盒可解释占比 | SQ8 量化体积 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`PVec` (`Vec64`)** | `[0..63]` (64d) | L7 核心 Payload 层 | **40 维** (`[0..39]`) | **8 维** (`[40..47]`) | **16 维** (`[48..63]`) | **62.5%** | **64 B** |
| **`PVec2x`** | `[0..127]` (128d) | `PVec` + 代码/JS/文章抑制器 + HTTP WAF 交互层 | **92 维** (`+52`：`[64..83]`, `[88..119]`) | **8 维** (`+0`) | **28 维** (`+12`：`[84..87]`, `[120..127]`) | **71.9%** | **128 B** |
| **`PVec4x`** | `[0..255]` (256d) | `PVec2x` + L4/TLS/NDR 高频攻击源锁定 + 宽桶全息层 | **148 维** (`+56`：`[128..183]`) | **16 维** (`+8`：`[184..191]`) | **92 维** (`+64`：`[192..255]`) | **57.8%** | **256 B** |

---

## Holdout 泛化精度与万级真实代码 / JS 混淆 / 文章 / CVE 盲测（`wild_holdout` + OOD 重训）

### 1. 标准零模板重叠 Holdout 基准评测

涵盖多态编码绕过攻击、JSFuck/Packer/原型链污染/格式化串，以及**纯正则表达式与含高危攻击关键字的 WAF/Suricata/SecRule/YARA 防御规则文本（`BenignRegexRule`，无 CWE）**、**多行配置文件/结构化日志/CLI 运维状态文本块（`BenignConfigLog`，无 CWE）**、`.min.js` 前端压缩包、`_0x` 商业混淆代码、多语言工程源码、安全教程文章、CMS 富文本 HTML、Prometheus/OIDC/K8s 健康探针、纯 5xx 上游故障、高并发 SPA 浏览器（`60+ RPS`）与高并发内部微服务（`80 RPS`）难负例（完整误报/漏报根因分析、训练语料扩充规范与逐类评测表详见 **[`docs/TRAINING_FP_FN_ANALYSIS.md`](./docs/TRAINING_FP_FN_ANALYSIS.md)**）：

| 评测模型与维度层级 | Holdout 样本数 | 总体准确率 (Acc) | 全类 Macro-F1 | 攻击类 Macro-F1 | 正常样本误报率 (Benign FPR) | 高迷惑难负例误报率 (Hard-Neg FPR) |
| --- | --- | --- | --- | --- | --- | --- |
| **`Matryoshka PVec2x (128d)`（默认预置，27 类）** | 649 | **98.77%** | **0.9877** | **0.9805** | **0.00%** (0/240) | **0.00%** (0/130) |
| **`Full-Stack PVec4x (256d)`（27 类）** | 649 | **99.54%** | **0.9955** | **0.9936** | **0.00%** (0/240) | **0.00%** (0/130) |
| **`Standalone PVec (64d)`（边缘极速初筛，27 类）** | 649 | **97.84%** | **0.9744** | **0.9741** | **0.00%** (0/240) | **0.00%** (0/130) |
| **`m128.Downgrade(64d)` 裁剪保持（27 类）** | 649 | **98.00%** | **0.9780** | **0.9714** | **0.00%** (0/240) | **0.00%** (0/130) |
| **`HTTP RequestClass (128d)`** | 500 | **100.00%** | **1.0000** | **1.0000** | **0.00%** (0/420) | — |
| **`HTTP ResponseClass (128d)`** | 250 | **100.00%** | **1.0000** | **1.0000** | **0.00%** (0/190) | — |
| **`HTTP TrafficClass (128d)`** | 250 | **100.00%** | **1.0000** | **1.0000** | **0.00%** (0/120) | — |
| **`Transport WireClass (256d, 9 类)`** | 84 | **100.00%** | **1.0000** | **1.0000** | **0.00%** (0/36) | **0.00%** (0/36) |

### 2. 11,033 条真实野生 GitHub / CVE 与生产 `.min.js` / 源码 / 长文章盲测（`examples/04_wild_github_audit`）

在完全未参与训练、严格按源文件哈希隔离的 `wild_holdout` 盲测集（`3,554` 条：`1,709` 条野生攻击 + `1,845` 条真实复杂负样本，移除测试集硬编码捷径字符串后）上：
- **真实复杂负样本误报率（`SensitivityBalanced`，总体误报率降至 `0.38%`，`7 / 1,845`；三大高难体裁合计误报率降至 `0.53%`，`7 / 1,323`）**：
  - `structured`（`372` 条大型 OpenAPI / JSON / GraphQL / JWT 报文）：**`0 / 372` 误报（`0.00%` FPR）**；
  - `prose`（`150` 条自然语句）：**`0 / 150` 误报（`0.00%` FPR）**；
  - `source_code`（`430` 条多语言 Go/TS/Python/Java/C99/SQL-DDL/YAML 源码文件）：`1 / 430` 误报（**`0.23%` FPR**）；
  - `tech_article`（`351` 篇含 ```` ``` ```` 漏洞复现代码块的中英文安全研究博客与 HTML 长文）：`1 / 351` 误报（**`0.28%` FPR**）；
  - `minified_js`（`542` 条真实生产 `.min.js` / Webpack / Vite / UMD / CodeMirror 打包产物，移除不安全盲放免检后）：`5 / 542` 误报（**`0.92%` FPR**）。
- **正则/防御规则、无威胁配置/日志文本块与抗夹带专项盲测（`N=96`）**：`40` 条业务校验正则与含高危关键字的 OWASP CRS/Suricata/SecRule/YARA 规则 **`40 / 40 (100.00%)` 精准归入无 CWE `BenignRegexRule`**；`30` 条 INI/YAML/Nginx/Redis/HAProxy 配置、结构化应用/访问日志与 CLI 状态表 **`30 / 30 (100.00%)` 精准归入无 CWE `BenignConfigLog`**；`26` 条伪装成 `^...$`、`/pattern/i` 或配置/日志夹带真实攻击载荷的对抗样本 **`26 / 26 (100.00%)` 全数检出（0 绕过）**。
- **长文夹带攻击检出率与偏移定位率（`5KB ~ 48KB` 中后段非围栏注入，`N=200`）**：**`96.00%` 威胁召回率（`192 / 200`）**、**`97.00%` 字节区间精准定位率（`194 / 200`）**，通过 `AnalyzeDocument` 输出异常段落起止字节偏移 `[ByteStart, ByteEnd)` 与主导算子链名称。
- **未见野生攻击总体威胁召回率**：提升至 **`92.57%`（`1,582 / 1,709`）**，精确家族命中 **`78.23%`（`1,337 / 1,709`）**，其中 `AtkJNDI` **`100.00%`**、`AtkCRLF` **`100.00%`**、`AtkPathTraversal` **`99.38%`**、`AtkSSTI` **`97.44%`**、`AtkSSRF` **`95.95%`**、`AtkXSS` **`95.25%`**、`AtkOpenRedirect` **`91.25%`**、`AtkCodeWebShell` **`87.50%`**、`AtkNoSQLiLDAPi` **`87.50%`**、`AtkSQLi` **`87.11%`**、`AtkXXE` **`82.00%`**、`AtkCMDi` **`78.05%`**、`AtkDeserialization` **`68.42%`**（较基线 `15.79%` 提升 `+52.63%`）、`AtkPromptInjection` **`44.83%`**。

---

## 快速上手

> 完整可运行代码与真实数据集请直接体验：**[`examples/`](./examples/README.md)**
> - `CGO_ENABLED=1 go run ./examples/01_explain_tiers`
> - `CGO_ENABLED=1 go run ./examples/02_train_and_eval`
> - `CGO_ENABLED=1 go run ./examples/03_http_and_wire_pipeline`
> - `CGO_ENABLED=1 go run ./examples/04_wild_github_audit -split=wild_holdout`
> - `CGO_ENABLED=1 go run ./examples/05_long_doc_and_waf_ndr`

### 1. 极速直读（`CWE + 置信度`，`0 allocs/op`）与按需 ATT&CK 战术详情

```go
package main

import (
	"fmt"
	"github.com/yaklang/secvec"
)

func main() {
	payload := "10086' UNION ALL SELECT username,password,email FROM users WHERE tenant_id='acme'-- "
	p2 := secvec.EmbedPayload2xString(payload) // 128d PVec2x（严格包含 PVec 64d 前缀）

	pm, _ := secvec.DefaultPayloadModel()

	// ① 极速无分配直读路径（PredictFast2x: 0 allocs/op, 0 B/op）：直接拿到 CWE + 置信度 + 中文攻击名与描述
	fast := pm.PredictFast2x(p2)
	fmt.Println(fast.BriefCN())
	// 输出: [CWE-89] 88.4% 概率为 SQL 注入（校准可信度 88.4% · T3_High 高可信）：SQL 数据库注入（UNION 联合查询、布尔/时间盲注、报错回显注入、堆叠查询与内联注释绕过）

	// ② 标准全解释路径（Predict2x）：额外包含 TopK、白盒 TopDrivers 与可读中文解释 ExplanationCN
	pred := pm.Predict2x(p2)
	fmt.Println("中文白盒解释:", pred.ExplanationCN)

	// ③ 按需懒加载生成完整 MITRE ATT&CK 报告（正常流量不触发，热路径零开销！）
	if pred.IsAttack {
		att := pred.EnrichATTACK()
		fmt.Printf("ATT&CK=%s(%s) | 战术=%s(%s) | 阶段=%s\n处置建议=%s\n",
			att.TechniqueID, att.TechniqueCN, att.TacticID, att.TacticCN, att.KillChainPhaseCN, att.MitigationCN)
	}
}
```

### 2. 全栈串行漏斗管线（`64d -> 128d 上下文消误报 -> 256d 传输层威胁`）

```go
eng, _ := secvec.NewDefaultEngine()

// 同时传入原始 HTTP 请求、响应与可选的 L4/TLS/DNS/会话时序 WireInput
rep := eng.AnalyzeFullStack(rawReqBytes, rawRespBytes, secvec.FlowMeta{LatencyMs: 25}, wireInput)

fmt.Println("HTTP 请求角色:", rep.RequestVerdict.Label)
fmt.Println("HTTP 响应定性:", rep.ResponseVerdict.Label, rep.ResponseVerdict.Meta.CWE)
fmt.Println("HTTP 双向流量:", rep.TrafficVerdict.Label)
if rep.Vec4x != nil {
	fmt.Println("L4/TLS/时序定性:", rep.WireVerdict.Label, rep.WireVerdict.Confidence)
}
// 实时 WAF + NDR 攻击源锁定 ("找出谁在攻击")
if rep.Attacker.IsAttacker {
	fmt.Printf("锁定攻击源: Role=%s Score=%.2f HighFreq=%v SpoofedUA=%v Reasons=%v\n",
		rep.Attacker.Role, rep.Attacker.Score, rep.Attacker.HighFrequency, rep.Attacker.SpoofedClient, rep.Attacker.Reasons)
}
for _, hit := range rep.ParamHits {
	fmt.Printf("恶意参数 [%s:%s] -> %s (%s / %s, conf=%.2f)\n",
		hit.Location, hit.Name, hit.Verdict.Label, hit.Verdict.Meta.CWE, hit.Verdict.Meta.AttackID, hit.Verdict.Confidence)
}
```

### 3. 模型从零训练、动态升降级、在线增量学习与 `.svmodel` 持久化

```go
// 1. 纯 Go 训练 128d 套娃分类器（含难负例 Focal Loss 与温度校准）
cfg := secvec.DefaultTrainConfig(secvec.SpacePayload)
cfg.InputDim = secvec.DimPVec2x
model, _ := secvec.Train(trainSamples, cfg)

// 2. 动态裁剪为 64d 边缘初筛模型，或升级为 256d 全栈模型
edge64, _ := model.Downgrade(secvec.DimPVec)
full256, _ := model.Upgrade(secvec.DimPVec4x)
_, _ = edge64, full256

// 3. 免重训毫秒级增量吸收新型漏洞家族并导出带 SHA-256 校验的 .svmodel
_ = model.LearnIncrementalSlice(secvec.ClassMeta{
	Name: "CustomZeroDay_RCE", IsAttack: true, Severity: 4, CWE: "CWE-94", AttackID: "T1190",
}, [][]float32{newExploitVec2x[:]}, 2)
_ = model.SaveFile("custom_v2.svmodel")
```

### 4. 边缘 WAF 旁路防 DDoS 熔断与单遍流式 Top-N 高密炸弹自检（`EdgeGuard` + `AnalyzeDocumentTopN`）

针对 `64KB` 高密度攻击载荷、大量部分子链（Sub-chain）重复对抗洪泛或大流量请求体 DDoS，`AnalyzeDocumentTopN` 采用**双库无位置存在门控（`gateDB`）+ 单遍 L1d 流式分段 + `Top-N`（默认 `Top 3`）子链/告警封顶饱和截断**，在首次遇到 `64KB` 高密 Payload 时即可自检标记 `HighDensityBomb=true` 并保持 **`740 ~ 1,100+ Mbps`（2 vCPU）** 线速吞吐；配合固定内存（64 分片 × 4 路组相联）的 `EdgeGuard` 可自动隔离高密炸弹 IP 与跨 CWE 高频扫描源，后续同 IP DDoS 请求直接 **`~127 ns/op`（`0 allocs/op`，0 CGO 调用）** 短路熔断：

```go
eg, _ := secvec.NewEdgeGuard(secvec.DefaultEdgeGuardConfig()) // 默认 TopN=3, 固定 4096 槽位防随机源 IP 撑爆内存

dec := eg.InspectPayload(clientIP, reqBodyOrURI)
if dec.FastShortCircuit {
	// 已隔离高危/DDoS IP：~127 ns/op 零分配短路跳过深扫
	return
}
if dec.ShouldReport {
	// 首次命中 64KB 高密炸弹 (HighDensityBomb) 或短窗多 CWE 累计超阈值（含 ReportCooldown 冷却去重）
	report := dec.BuildReport(time.Now()) // 懒加载补充 MITRE ATT&CK + Top-N 异常字节区间 Findings
	_ = report                            // 异步上报中心 WAF 控制面下发封禁/限速策略
}
```

---

## 预置四层分类体系一览

1. **`PayloadClass`（16 类攻击向量 + 11 类正交正常形态锚点，直出 CWE & MITRE ATT&CK，全栈共 61 类预置标签）**：
   - `AtkSQLi` (`CWE-89`)、`AtkXSS` (`CWE-79`)、`AtkCMDi` (`CWE-78`)、`AtkPathTraversal` (`CWE-22`)、`AtkSSTI` (`CWE-1336`)、`AtkSSRF` (`CWE-918`)、`AtkDeserialization` (`CWE-502`)、`AtkJNDI` (`CWE-917`)、`AtkXXE` (`CWE-611`)、`AtkCodeWebShell` (`CWE-94`)、`AtkNoSQLiLDAPi` (`CWE-943`)、`AtkCRLF` (`CWE-113`)、`AtkOpenRedirect` (`CWE-601`)、`AtkAuthTamper` (`CWE-287`)、`AtkPromptInjection` (`CWE-1427`)、`SuspiciousObfuscation` (`CWE-693`)
   - 正常锚点（均严格满足 `IsAttack=false`、`CWE=""`、`Tier=T0_Benign`）：`BenignNumeric`、`BenignAlphaIdent`、`BenignHashUUID`、`BenignTokenB64`、`BenignStructured`、`BenignURIPath`（兼容 `BenignContact` 别名）、`BenignCodeJS`（生产 `.min.js`/`_0x` 混淆包与多语言源码）、`BenignMarkupDoc`（技术长文与干净 CMS 富文本 HTML）、`BenignNaturalText`、**`BenignRegexRule`（无 CWE 纯正则表达式与 WAF/Suricata/SecRule/YARA 防御规则文本）**、**`BenignConfigLog`（无 CWE 多行配置文件、结构化应用/访问日志与 CLI 运维状态文本块）**
2. **HTTP 应用交互层（`128d PVec2x`）**：
   - `RequestClass`：`ReqAuthLogin`、`ReqAdminControl`、`ReqDataQuery`、`ReqBulkExport`、`ReqFileUpload`、`ReqDebugMetadata`、`ReqWebhookRPC`、`ReqStaticAsset`
   - `ResponseClass`：`RespNormalAPI`、`RespNormalPage`、`RespAuthDenied`、`RespBizError`、`RespStackTraceLeak`、`RespSecretConfigLeak`、`RespDirListing`、`RespCmdEcho`、`RespAbnormalDump`
   - `TrafficClass`：`TfcNormalUser`、`TfcNormalAPIClient`、`TfcReconScan`、`TfcCredentialBrute`、`TfcExploitBlocked`、`TfcExploitSucceeded`、`TfcSensitiveLeak`、`TfcAIAgentProbe`
3. **传输 / TLS / 会话时序 / 高频攻击源层（`256d PVec4x WireClass`，9 类）**：
   - `WireNormal`（含高 QPS 正常 SPA 浏览器与高并发微服务）、`WireFragmentBypass`（TCP 微小分片/微 Chunk 拆分绕过）、`WireC2Beacon`（低抖动周期心跳/DGA/自签 TLS）、`WireDNSTunnel`（高熵长标签 DNS 隐蔽隧道）、`WireSlowDoS`（Slowloris/极小窗口连接耗尽）、`WireRawProtoExploit`（Redis RESP/Java JRMP/JDWP/SMB/SOCKS 原生流利用）、`WireReconSweep`（高频 SYN/RST 或高 4xx 横向测绘）、`WireHighFreqFuzzer`（同端点高频参数变异 Fuzz / 跨 CWE 爆破 / 伪造浏览器 UA+自动化 TLS 风暴）、`WireAIAgentSession`（大模型推理停顿 + 隐藏线索精准追击）

---

## 吞吐量、带宽与体积基准（`CGO_ENABLED=1`）

以下为 **Intel(R) Xeon(R) CPU @ 2.30GHz（`linux/amd64`，2 vCPU）** 下 `go test -bench=. -benchmem -benchtime=1s` 实测数据：

| 基准项 | 单核 / 并行耗时 | 单核 / 并行 QPS 或线速带宽 | 堆内存分配 | 说明 |
| --- | :---: | :---: | :---: | --- |
| **`PredictFast2x`（CWE+置信度直读）** | **`10.23 µs`** (`10,228 ns`) | **`~97,770 QPS/core`** | **`0 B / 0 allocs`** | 无分配直出 CWE、中文攻击名/描述、可信度与 Tier |
| **`Predict2x`（含 TopK/TopDrivers/中文解释）** | `17.15 µs` (`17,153 ns`) | `~58,300 QPS/core` | `2,080 B / 18 allocs` | 全解释路径（Fast 路径快 **1.68×** 且零 GC 压力） |
| **`Predict2x` + 按需 `EnrichATTACK()`**（5% 告警率） | **`10.75 µs`** (`10,747 ns`) | **`~93,050 QPS/core`** | `109 B / 1 alloc` | 95% 正常流量跳过 ATT&CK，仅额外 **`+0.52 µs` (+5%)** |
| **`GenerateATTACK()`（单次 ATT&CK 报告生成）** | `4.87 µs` (`4,872 ns`) | — | 按需触发 | 仅在命中攻击且调用 `EnrichATTACK()` 时产生 |
| **`AnalyzePayloadFast`（UUID/纯标量快速门控）** | **`3.45 µs`** (`3,449 ns`) | **`~289,930 QPS/core`** | **`0 B / 0 allocs`** | 干净 ID/数字秒级直通放行 |
| **`EmbedPayload2x + PredictFast2x`（端到端单核）** | **`22.60 µs`** (`22,600 ns`) | **`~44,157 QPS/core`（2 核 `90,841 QPS`）** | **`0 B / 0 allocs`** | 向量化 + 128d 分类端到端零堆分配 |
| **`Streaming64KClean`（64KB 生产 `.min.js` 全扫）** | **`699.3 µs`** (2 vCPU) | **`93.71 MB/s`（`786.1 Mbps`）** | **`0 allocs/op`** | 单遍 L1d 流式 + `gateDB` 零命中复用（单核 `406~482 Mbps`） |
| **`Streaming64KDenseAttackTopN`（64KB 高密 SQLi+XSS 炸弹）** | **`497.1 µs`** (2 vCPU) | **`131.83 MB/s`（`1,105.9 Mbps`）** | `1,792 B / 1 alloc` | 首次即检出 `HighDensityBomb` + 提取 Top-3 `Findings`（较旧版 `29.9 Mbps` 提速 **36×**） |
| **`Streaming64KSubchainFlood`（64KB 对抗子链洪泛炸弹）** | **`742.2 µs`** (2 vCPU) | **`88.30 MB/s`（`740.7 Mbps`）** | **`0 B / 0 allocs`** | `512B` 微窗饱和 + 位掩码去重 + 尾部隐藏攻击防漏检 |
| **`EdgeGuardShortCircuitDDoS`（已隔离高危 IP DDoS 熔断）** | **`127.0 ns`** (2 vCPU) | **`~7,874,000 QPS`（等效 `>4,300 Gbps` 丢弃带宽）** | **`0 B / 0 allocs`** | 64 分片 4 路组相联无 CGO 零开销短路 + `ReportCooldown` 上报去重 |
| **`AnalyzeDocument`（1MB 高密恶意体 / 全 `'A'`+RCE）** | **`898.0 µs`** / `1.01 ms` | **`1,113.6 MB/s` (`9.34 Gbps`)** / `986.4 MB/s` | 有界多窗口 + 游程折叠 | 1MB 极端超长填充电阻断耗时 `<1ms` 量级 |
| **`DissectHTTPFlow2x128`（HTTP 解析+参数向量化）** | `54.51 µs` (`54,506 ns`) | `~18,347 flows/s/core` | `15.1 KB / 75 allocs` | 单遍分词与参数定位（10,000 参数畸形包单核 `736.4 Mbps`） |
| **`AnalyzeHTTPFullFlow`（完整 L7+Req/Resp/Attacker）** | `122.9 µs` (`122,900 ns`) | `~8,137 flows/s/core`（2 核 `13,846`） | `36.4 KB / 203 allocs` | 全参数+3 模型+攻击源画像闭环 |

> **Apple Silicon M 系列参考值（arm64, `CGO_ENABLED=1`）**：单核短载荷向量化+推理 `11.17 µs`（`~89,500 QPS/core`）、`CascadeFunnelFastScalar` `1.74 µs`（`~575,300 QPS/core`）、`32KB` 长文档全扫 `396.5 µs`（`82.2 MB/s`）。按 16 核服务器线性折算，`PredictFast2x` 端到端可达 **`60 万+ QPS`**，`64KB` 高密对抗流量单机吞吐超 **`6 ~ 9+ Gbps`**，已隔离攻击源短路能力超 **`6,000 万+ QPS`**。

- **内置全套 5 个预训练模型总体积**：合计 **`294,650 B`（约 `287.7 KB`）**（`payload` + `request` + `response` + `traffic` + `wire`，可通过 `CGO_ENABLED=1 go generate ./...` 一键确定性重训练并执行 Holdout 精度门禁校验）。

## License

MIT License

