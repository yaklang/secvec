# SecVec 大模型数据清洗与百万级语料扩展工程指南（SOP）

> 本文记录早期数据扩充方案。仅在具有明确训练许可的离线数据上使用。自动标注需独立复核，校准和留出数据需隔离。当前训练入口和限制见[进阶指南](ADVANCED.md#training-and-evaluation)。

本文档固化了 SecVec `v0.2.6+` 面向 **30 万 ～ 100 万（300k–1M+）** 级安全语料扩展的标准数据工程架构、高杠杆采集配比、标准 JSONL 数据契约，以及使用强推理大模型（如 `deepseek-flash-cyber`、`deepseek-v3`、`gpt-4.1`、`claude-sonnet-4` 等 OpenAI 兼容接口）执行**零泄漏清洗 → 边界自适应去重 → CWE/ATT&CK 交叉验真精标 → 混合引擎重训与四道门禁验收**的完整命令行 SOP。

> **安全红线**
> 1. **严禁硬编码密钥**：任何 API Key 仅允许通过环境变量 `SECVEC_LLM_API_KEY`（或运行时临时 CLI 参数）传入，严禁写入源码、脚本、配置文件、测试或 Git 提交历史。
> 2. **严禁污染测试与评测集**：任何清洗、挖掘、合成与校准流程必须开启 `QuarantineIndex` 排他锁，绝对禁止接触或打印（仅允许 `-show 0`）`wild_holdout`、内置 `holdout`、`crawler_identity_holdout` 及 `is_needle=true` 样本。
> 3. **锁死 64d/128d/256d 套娃契约**：扩充语料与升级算法时，必须保持 `PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256)` 比特级前缀恒等及 `docs/DIMENSIONS.md` 256 维定义 100% 不变。

---

## 一、面向 30w～100w 扩展的 5 类高杠杆数据与推荐配比

在具备 `128d/256d` 高解释性白盒特征与 **DeepV3 + C99 无分支对称决策树（Matryoshka Oblivious GBDT）** 混合分类底座后，单纯堆砌同质化扫描器字典收益极低。扩充至 30w～100w 规模时，应严格按以下 **5 类高杠杆数据源** 进行配比采集：

| 序号 | 数据类别 | 推荐占比 | 目标规模（以 50w 为例） | 核心采集来源与采样策略 | 解决的模型痛点 |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **1** | **网关 / WAF / Agent 护栏 `T1/T2` 灰区样本** | **30%** | ~150,000 | 线上边缘网关/WAF/AI 护栏中现役模型预测处于模糊带（`AttackProb ∈ [0.12, 0.88]`、`IsOOD=true` 或多原语弱激活竞争区）的脱敏参数与请求体 | 直接填充决策超平面交界处的支撑向量，消除长尾变形漏报与边界抖动 |
| **2** | **大模型红蓝孪生对抗对（Red-Blue Twin Pairs）** | **22%** | ~110,000 | 针对长尾与跨类易混淆家族（`AtkPromptInjection`、`AtkDeserialization` 无魔数 Gadget 类链、`AtkOpenRedirect ↔ AtkSSRF`、`AtkCMDi ↔ AtkPathTraversal`、`AtkCodeWebShell` 注释/反射拆分、`AtkXXE`），每合成 1 条多态绕过红队载荷，**同步成对生成 1 条外观高度相似的蓝队良性硬负例** | 迫使对称树分裂面与 DCN-v2 交叉层学习精确语法结构差异，而非过拟合单个危险关键字 |
| **3** | **前端 `.min.js` / 多语言源码 / 技术文档硬负例** | **24%** | ~120,000 | 真实 CDN/SSR 前端生产包（Webpack/Vite/Next.js SSR/Monaco/CodeMirror/Prism/Highlight.js）、C/C++/Go/Rust/Java/TS/Python 含 SQL/Shell/HTML 字面量的工程源码切片、含 ``` 围栏 PoC 的安全博客与 WAF/Suricata/YARA 规则文本 | 将生产环境代码包、开发者论坛、运维配置与 API 文档的误报率压制在 `<= 0.10%` |
| **4** | **新兴 AI 爬虫 / Agent 客户端 / 扫描器指纹库** | **8%** | ~40,000 | 最新搜索引擎与 AI 检索/训练爬虫 UA（`GPTBot`、`OAI-SearchBot`、`ClaudeBot`、`Google-Extended`、`PerplexityBot`、`Applebot-Extended`）、`llms.txt`/`robots.txt`/`.well-known/*` 协议流量，对比新兴漏洞扫描器/Fuzzer/自动化 Agent 测绘探针 | 精准消歧合规自动化生态流量（`BenignCrawlerBot`）与主动资产测绘（`ReconScannerProbe`） |
| **5** | **路由隔离的完整双边 HTTP 交互流（Req + Resp）** | **16%** | ~80,000 | 完整 `raw_req + raw_resp + latency_ms` 事务对，按业务路由组 `route_group` 严格做 80/20 训练/验证隔离；重点覆盖 WAF 403 拦截、500 堆栈/SQL 报错回显、200 命令执行回显、加密 WebShell 双向流、`.env`/私钥/目录泄漏，以及正常微服务 400/404/503 业务报错硬负例 | 支撑 `RequestClass(8)` × `ResponseClass(9)` × `TrafficClass(8)` 全栈双边判定达到接近 `100%` 闭环精度 |

---

## 二、标准 JSONL 输入与输出数据契约

`cmd/secvec-clean` 原生支持通过 `-input-jsonl` 接入自有网关日志或外部原始语料（支持逗号分隔多个 JSONL 文件），并输出可直接喂给 `cmd/secvec-gen` 的标准洗净数据集。

### 2.1 自定义外部输入格式（`-input-jsonl`）

#### （A）L7 载荷 / 参数 / 文本片段输入格式
每行一个 JSON 对象（`hint_label` / `label` 可选；若仅提供单边 `raw_request` 而无 `payload`，工具会自动调用 `DissectHTTP` 拆解参数、URI 与请求体进入清洗流水线）：

```json
{"id":"gw_20261210_0001","source":"edge_waf_t2_gray","hint_label":"AtkOpenRedirect","payload":"redirect_uri=https://login.example.com@evil-auth.io/oauth/callback","is_hard_negative":false}
{"id":"gw_20261210_0002","source":"frontend_ssr_chunk","hint_label":"BenignCodeJS","payload":"!function(e,t){\"use strict\";function n(r){return r.querySelector(\"select,option,script\")}}(window,document);","is_hard_negative":true}
```

#### （B）双边 HTTP 完整交互流输入格式
当行内同时包含 `raw_req`（或 `raw_request`）与 `raw_resp`（或 `raw_response`）时，自动进入 Plan B 双边流清洗与路由隔离切分流水线：

```json
{
  "id": "flow_prod_00001",
  "route_group": "rg_checkout_v2_coupon",
  "split": "train",
  "raw_req": "POST /api/v2/checkout/coupon HTTP/1.1\r\nHost: shop.example.com\r\nContent-Type: application/json\r\n\r\n{\"code\":\"WINTER26\"}",
  "raw_resp": "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\n\r\n{\"error\":\"coupon_expired\"}",
  "latency_ms": 14.5,
  "req_class": "ReqDataQuery",
  "resp_class": "RespBizError",
  "tfc_class": "TfcNormalAPIClient",
  "is_hard_negative": true
}
```

### 2.2 `cmd/secvec-clean` 标准洗净输出格式

清洗完成后在 `-cache-dir`（默认 `.cache/corpora/`，已被 `.gitignore` 忽略，不入 Git 库）生成以下核心产物：

1. **`payload_extra_clean.jsonl`**（高纯度主干扩展训练集，供 `cmd/secvec-gen -extra-corpus` 并行加载）：
   ```json
   {"id":"custom_000128","source":"cyber_extra:edge_waf_t2_gray","label":"AtkSQLi","split":"train","is_hard_negative":false,"payload":"1' AND GTID_SUBSET(CONCAT(0x7e,(SELECT USER()),0x7e),1)-- "}
   ```
2. **`payload_reviewed_cal.jsonl`**（大模型精标高价值边界样本 `split="train"` + 独立部署比例校准集 `split="calibration"`，供 `cmd/secvec-gen -reviewed-corpus` 加载）：
   ```json
   {"id":"twin_redir_0042","source":"cyber_rev:ds_cyber_red_twin_AtkOpenRedirect","label":"AtkOpenRedirect","split":"train","payload":"next=https:evil-sso.example.org/ callback"}
   {"id":"cdn_prism_sql_w2600_0","source":"cyber_cal:cdn_minjs_prism_sql","label":"BenignCodeJS","split":"calibration","is_hard_negative":true,"payload":"Prism.languages.sql={comment:{pattern:/(^|[^\\\\])(?:\\/\\*[\\s\\S]*?\\*\\/|(?:--|\\/\\/|#).*)/}...}"}
   ```
3. **`http_flow_clean.jsonl` / `http_flow_deep.jsonl`**（按 `route_group` 严格 80/20 路由隔离的双边 HTTP 流语料，供 `cmd/secvec-gen -flow-corpus` 加载）。
4. **`wire_telemetry_clean.jsonl`**（按 `session_group` 严格 80/20 会话隔离的 L4/TLS/NDR `256d` Wire 遥测语料，供 `cmd/secvec-gen -wire-corpus` 加载）。
5. **`zero_prim_mining_queue.jsonl`**（双模型盲审一致 `judge_count >= 2 && confidence >= 0.95` 但当前白盒原语 `maxPrim < 0.35` 的零原语绕过真阳样本队列：一路供 Ragel 新算子归纳挖掘，另一路打标 `verified_zero_prim: true` 破除 `matchesClassDominantFeature` 过滤回音室直接入训）。
6. **`llm_payload_cache.jsonl` / `llm_flow_cache.jsonl`**：按内容哈希持久化的断点续跑缓存；中途中断、`-offline` 离线回放或增量追加新 JSONL 时，已审样本 **0 Token 重复消耗**。

---

## 三、完整工程化命令行 SOP（五步闭环）

### 步骤 0：配置大模型环境变量（严禁硬编码 API Key）

以 PowerShell 为例（Linux/macOS 使用 `export SECVEC_LLM_API_KEY="..."`）：

```powershell
Set-Location "C:\Users\V\Projects\secvec"
$env:CGO_ENABLED = "1"
$env:SECVEC_LLM_API_KEY = "<YOUR_API_KEY>"
```

### 步骤 1（可选）：自动化 `128d` 盲区与误报根因挖掘

仅扫描训练集与已缓存外部语料（严禁触碰任何 Holdout），自动提取「大模型高置信判攻击但白盒原语 `<0.30` 或跨类混淆」与「良性代码/文档误报边界」两类失败簇，输出词法归纳报告至 `.cache/corpora/mining_report_128d.json`：

```powershell
go run ./cmd/secvec-clean `
  -mode mine `
  -api-url "https://aibalance.yaklang.com/v1/chat/completions" `
  -model "deepseek-flash-cyber" `
  -cache-dir ".cache/corpora"
```

### 步骤 2：执行零泄漏隔离 + 边界自适应去重 + CWE/ATT&CK 交叉验真精标

- **接入自有百万级 JSONL 数据（开启 `-coreset-dedup` 边界自适应去重与 `-require-cwe-match` 强校验）**：
  - 在高置信安全/攻击簇内部自动按 `cos >= 0.975` 强力压缩同质模板；
  - 在 `AttackProb ∈ [0.12, 0.88]` 正负交界灰区或多原语/抑制器竞争区自动放宽至 `cos >= 0.999` 高密度保留边界样本；
  - 强制校验大模型输出的 `label`、`cwe`（精确匹配 `CWE-xxx`，良性类必须为 `NONE`）与 `attack_id`/`tactic`（`Txxxx`/`TAxxxx`）三元组自洽且 `confidence >= 0.92`；
  - 自动切分代表真实部署分布的独立 `calibration` 集。

```powershell
# 模式 A：仅清洗自定义外部 JSONL（推荐用于自有网关大规模脱敏日志清洗，可随时切换更强推理模型）
go run ./cmd/secvec-clean `
  -mode ingest `
  -input-jsonl "D:/corpora/gateway_gray_t1_t2.jsonl,D:/corpora/frontend_bundles.jsonl" `
  -custom-only `
  -api-url "https://aibalance.yaklang.com/v1/chat/completions" `
  -model "deepseek-flash-cyber" `
  -min-conf 0.92 `
  -require-cwe-match=true `
  -coreset-dedup=true `
  -coreset-inner-cos 0.975 `
  -coreset-boundary-cos 0.999 `
  -workers 16 `
  -batch-size 20 `
  -max-llm-payloads 100000 `
  -cache-dir ".cache/corpora"

# 模式 B：联合公开基准源 + 红蓝孪生对抗合成 + 自定义语料全量清洗（Plan A + Plan B）
go run ./cmd/secvec-clean `
  -mode all `
  -input-jsonl "D:/corpora/custom_extra.jsonl" `
  -model "deepseek-flash-cyber" `
  -min-conf 0.92 `
  -require-cwe-match=true `
  -coreset-dedup=true `
  -max-llm-payloads 50000 `
  -max-llm-flows 10000 `
  -cache-dir ".cache/corpora"
```

### 步骤 3：混合引擎重训与独立校准（先输出至 `candidate/` 目录）

`cmd/secvec-gen` 会自动启用大容量吸收底座：
1. **自适应多质心扩容（`AdaptiveMaxPrototypes`）**：当总训练样本 $\ge 80\text{k}$ 时自动按对数曲线弹性扩容复杂类别的球面质心上限（严格受控于 C99 快速推理块 `1024` 原型总上限）；
2. **DeepV3 3-Teacher 知识蒸馏 + 混淆对非对称排斥损失（`-confusion-repulsion=0.35`）**；
3. **C99 无分支对称决策树残差集成（`-tree-count=56 -tree-depth=5`）**：前一半树严格分裂 `[0..63]` 核心维，确保 `Downgrade(64)` 原生保留对称树残差增益；
4. **独立 `calibration` 双阶段校准**：依次执行 `CalibrateAttackTemperature`（Brier 温度校准）与 `CalibrateNeymanPearsonBiases`（锁死良性/硬负样本零新增误报约束下的长尾 CWE 偏置校准）。

```powershell
go run ./cmd/secvec-gen `
  -anchor-teacher "assets/payload.svmodel" `
  -anchor-weight 0.42 `
  -extra-corpus ".cache/corpora/payload_extra_clean.jsonl" `
  -reviewed-corpus ".cache/corpora/payload_reviewed_cal.jsonl" `
  -flow-corpus ".cache/corpora/http_flow_deep.jsonl" `
  -wire-corpus ".cache/corpora/wire_telemetry_clean.jsonl" `
  -extra-max-per-class 32000 `
  -epochs 22 `
  -batch 384 `
  -teachers 3 `
  -tree-count 56 `
  -tree-depth 5 `
  -confusion-repulsion 0.38 `
  -np-bias-cal=true `
  -skip-comparisons `
  -out-dir ".cache/candidate"
```

---

## 三（续）、深水数据挖掘与租户级零重训微调 SOP（`v0.2.11+`）

当公开漏洞字典（SecLists / PayloadsAllTheThings）边际收益递减时，使用以下四类深水数据管道精修决策超平面：

### 3.5 一键深水边界合成 + 解析器差分 + 5 视图协议增广 + `256d` Wire 遥测构建（`-mode mine-deep`）
无需外部 API Key（支持 `-offline` 复用本地审计缓存），一次性构建：
- **Top 混淆对最小编辑距离三元组**（`OpenRedirect ↔ SSRF`、`CMDi ↔ PathTraversal/XSS/WebShell`、`SSTI ↔ WebShell/Deser`、`PromptInjection ↔ MarkupDoc/NaturalText`），配合跨类混淆自适应 Coreset（内部 `0.990`、边界与跨类竞争样本 `0.9995`）；
- **5 种协议封装视图增广**（`ExpandVerifiedTransportSamples`：裸值、`%XX` Query、Cookie KV、RFC 8259 JSON 转义字符串、Multipart 表单切片）；
- **真实后端解析器差分硬正例**（如 `SELECT[col]FROM[tbl]`、`;cat</etc/passwd`、ANSI-C `$'...'`、XStream/SnakeYAML/JdbcRowSet/Pickle-v0、间接工具标签与图片外带提示词注入）；
- **现代框架与运维 DSL 红蓝成对语料**（Next.js App Router RSC Flight `text/x-component` / `__next_f`、ProseMirror/Quill/Slate 富文本 AST、PromQL / Grafana Loki LogQL `line_format "{{.msg}}"` / ES QueryDSL / Splunk SPL）；
- **会话隔离 `256d` Wire NDR 遥测语料**（TCP 1~2B 分片逃逸、Slowloris、C2 低抖动信标、TLS 降级/JA3 扫描器、高频撞库 vs WebSocket/gRPC/CDN 突发正常流）。

```powershell
go run ./cmd/secvec-clean `
  -mode mine-deep `
  -coreset-inner-cos 0.990 `
  -coreset-boundary-cos 0.9995 `
  -cache-dir ".cache/corpora"
```

### 3.6 线上旁路“分歧矿”自动回捞（`firebreak-edge` / Shadow WAF `-mode mine-shadow`）
调用 `secvec.MineShadowDisagreements` 从线上旁路 HTTP 观测日志自动挖掘两类最高含金量样本：
- **Type-A 漏报矿**：触发后端 `500` SQL/堆栈泄漏、`200` 命令执行回显、敏感凭据泄漏、时间盲注 RTT 突增（`>= 4x BaselineP99`）或确定性规则命中，但 `SecVec AttackProb < 0.50`；
- **Type-B 业务硬负例矿**：`SecVec` 判 `T2/T3` 灰区/告警，但响应为干净 `2xx` 且经 `ClusterAndTag2x` 聚成高频高内聚（`Cohesion >= 0.90`）业务参数模板簇。

```powershell
go run ./cmd/secvec-clean `
  -mode mine-shadow `
  -shadow-input "D:/edge_logs/firebreak_shadow_observations.jsonl" `
  -verify-model "qwen-max" `
  -cache-dir ".cache/corpora"
```

### 3.7 租户级秒级零重训偏置微调（`-calibrate-only` / `Model.CalibrateTenant`）
无需重跑梯度下降或重训决策树，仅用目标站点旁路采集的 `3,000 ~ 5,000` 条校准样本，在亚秒级完成站点分层加权（`BalanceSiteCalibrationWeights`）+ Brier 温度校准 + Neyman-Pearson **零新增误报约束**下的 CWE 类偏置精调（可选吸收已验真业务白名单锚点）：

```powershell
go run ./cmd/secvec-gen `
  -calibrate-only `
  -in-model "assets/payload.svmodel" `
  -tenant-corpus "D:/tenant_acme/site_calibration.jsonl" `
  -tenant-prefix "tenant_acme:" `
  -tenant-share 0.35 `
  -out-model "D:/tenant_acme/payload_acme.svmodel"
```

### 步骤 4：四道上线门禁强检与模型晋升

只有同时通过以下 **四道硬门禁** 的候选模型，才允许从 `candidate/*.svmodel` 覆盖晋升至 `assets/*.svmodel`：

1. **门禁 1 — 内置种子与外部路由隔离 Holdout 门禁**（由 `cmd/secvec-gen` 自动强校验，不达标直接 `exit 1`）：
   - Payload `128d` Holdout：`AllMacroF1 >= 0.9800` 且 `HardNegFPR < 0.005`（目标 `0.00%`）；
   - HTTP Flow 外部未见路由 Holdout：`ExtMacroF1 >= 0.9600` 且 `ExtBenignFPR < 0.003`（目标 `0.00%`）。
2. **门禁 2 — 零泄漏 `wild_holdout` 真实世界 OOD 审计（强制 `-show 0` 严禁打印样本明细）**：
   ```powershell
   go run ./examples/04_wild_github_audit -split wild_holdout -model "candidate/payload.svmodel" -show 0
   ```
   核验指标：攻击总检出率、精确 CWE 归类率、`.min.js` / `source_code` / `prose` / `structured` / `tech_article` 分体裁误报率，以及 `200` 篇 5KB～48KB 长文档未围栏 Needle 检出率均不退化。
3. **门禁 3 — 晋升 `assets/*.svmodel` 并跑通全量单元/并发竞态/套娃恒等/C99 对齐测试**：
   ```powershell
   Copy-Item "candidate\*.svmodel" "assets\" -Force
   Remove-Item "candidate" -Recurse -Force
   go vet ./...
   go test -race -count=1 ./...
   ```
   必须 100% 通过 `TestDimensionDocSync`、`TestMatryoshkaPrefixIdentityAndSQ8`、`TestCFastPureGoParity`（C99 与纯 Go 预测 100% 一致且置信度误差 `< 1e-4`）及 `calibration_test.go`。
4. **门禁 4 — 零分配与微秒级吞吐基准回归验证**：
   ```powershell
   go test -run="^$" -bench="Benchmark(EmbedPVec64|EmbedPVec2x128|DissectHTTPFlow2x128|Short512EmbedAndPredictFast|CascadeFunnelFastScalar|AnalyzeHTTPFullFlow)" -benchmem .
   ```
   确认核心嵌入与 C99 融合推理路径严格保持 `0 allocs/op` 且吞吐延迟无退化。

---

## 四、超大规模（100w+ 样本）可选稀疏词法残差扩展接口

当私有部署场景语料突破 **100 万级** 且包含特定业务专有 API 字段/协议关键字时，无需改动 `64d/128d/256d` 向量协议，可通过 `TrainConfig.LexicalProjector`（实现 `secvec.LexicalResidualProjector` 接口）挂载外置轻量稀疏词法哈希残差表，与 `DeepV3 + ObliviousForestV3` 的多类 Logits 线性叠加，实现维度零膨胀条件下的无限词表吸收能力。
