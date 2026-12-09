# `secvec` 真实数据集与实战处理教程（`examples/`）

本目录收录了从 [`yaklang/hack-skills`](https://github.com/yaklang/hack-skills)、[`swisskyrepo/PayloadsAllTheThings`](https://github.com/swisskyrepo/PayloadsAllTheThings)、`SecLists`、`OWASP CRS`、`nuclei-templates` 以及真实生产 `.min.js` 前端包、多语言工程源码、安全技术博客抽取并结构化标注的大规模数据集，配套 5 个**单协程确定性串行执行（`CGO_ENABLED=1` 链接 [`github.com/yaklang/minirehs`](https://github.com/yaklang/minirehs) SIMD/MVS 自动机引擎）**的完整可运行教程程序。

---

## 1. 数据集说明（`examples/datasets/`）

### 1.1 [`datasets/payloads_hackskills_patt.jsonl`](./datasets/payloads_hackskills_patt.jsonl)
包含 **110+ 条**带溯源出处的真实攻防样本，严格按 `train` 与 `holdout` 隔离切分：
- **15 类真实攻击载荷**：覆盖 `hack-skills` 与 `PayloadsAllTheThings` 中的典型原语及 WAF 绕过变种，包括 MySQL 版本内联注释 `/*!50000UNION*/`、PostgreSQL `pg_sleep`、XSS 多上下文逃逸、Unix `${IFS}` / PowerShell `-enc` 命令注入、双重 URL 编码目录穿越、`gopher://` / IPv6 映射云元数据 SSRF、Jinja2/FreeMarker/SpEL 模板反射链、Log4Shell `${${lower:j}ndi:...}` 嵌套混淆、Java `rO0AB`/Fastjson `@type`/PHP/Pickle 反序列化、XXE OOB/`php://filter`、MongoDB `$ne`/`$where`/LDAP 注入、PHP/JSP 一句话 WebShell、CRLF 响应拆分、开放重定向权威欺骗、JWT `alg:none` 篡改以及中英文 LLM Prompt Injection。
- **高迷惑业务难负例（`is_hard_negative: true`）**：专门收录包含 `select ... from`、`union`、`update`、`script`、`admin` 等敏感词的中英文客服工单、技术博客语句、GraphQL 查询、带有效签名的标准 JWT 与复杂业务 URL，用于检验 `PVec2x (128d)` 抑制器的零误报能力。

### 1.2 [`datasets/http_flows.jsonl`](./datasets/http_flows.jsonl)
包含 **15 个端到端真实网络攻防场景**，覆盖：
1. 正常浏览器商品页访问（含 TLS GREASE / `h2` 现代浏览器指纹）
2. **上下文消误报典型案例**：正常工单 JSON 评论中出现 `select ... from ... update ... script`，验证 `128d` 上下文抑制器不误报
3. 企业微服务 `MCP / JSON-RPC` 认证调用
4. `nuclei` 漏洞扫描器高频探测 `/.env`（伴随高 4xx 会话统计）
5. 自动化脚本登录口令爆破（`401 Unauthorized`）
6. `sqlmap` 发起 `UNION SELECT` 注入被 WAF `403` 拦截（`TfcExploitBlocked`）
7. 报错 SQL 注入打穿后端并触发 `500` 数据库异常堆栈泄露（`TfcExploitSucceeded`）
8. OS 命令注入成功执行并在响应体回显 `uid=0(root)` 与 `/etc/passwd`（`RespCmdEcho` + `TfcExploitSucceeded`）
9. 调试接口未授权访问泄露 `AWS_SECRET_ACCESS_KEY` 与 RSA 私钥（`RespSecretConfigLeak`）
10. 后台全量客户 CSV 批量脱库下载（`ReqBulkExport` + `RespAbnormalDump`）
11. **AI 黑客 Agent 会话**：无静态资源请求、每次响应后停顿 `1.9s ~ 3.1s` 进行大模型推理并精准追击 `/.well-known/edge-diag/openapi.json`（`TfcAIAgentProbe` + `WireAIAgentSession`）
12. TCP `<16B` 微小分片 + HTTP `1-byte` Chunked 拆分绕过 WAF（`WireFragmentBypass`）
13. 5 秒受控抖动周期 C2 心跳 + DGA 随机域名 + 自签名证书（`WireC2Beacon`）
14. UDP 53 超长高熵子域名 DNS `TXT` 隐蔽外带隧道（`WireDNSTunnel`）
30. Redis `6379` 端口未授权 RESP 协议写定时任务原始 TCP 字节流（`WireRawProtoExploit`）

### 1.3 [`datasets/wild_github_benchmark.jsonl`](./datasets/wild_github_benchmark.jsonl)
汇聚 GitHub 公共安全仓库（`danielmiessler/SecLists`、`swisskyrepo/PayloadsAllTheThings`、`coreruleset/coreruleset` OWASP CRS 回归集、`toramanemre/log4j-rce-detect-waf-bypass`）、`projectdiscovery/nuclei-templates` 真实历史 CVE 模板，以及真实生产 `.min.js` 前端打包产物（`256B ~ 64KB`）、Go/TS/Python/Java/C99/SQL-DDL/YAML 多语言工程源码、含代码块的安全研究 Markdown/HTML 长文、OpenAPI/GraphQL 结构化流量与 **`5KB ~ 48KB` 长文/大 JSON 中后段非围栏夹带攻击（Needle-in-a-Haystack）** 的 **11,033 条大规模评测集**（严格按源文件哈希隔离切分为 `wild_train` 与完全未参与训练的 `wild_holdout` 盲测集）。

---

## 2. 五步实战教程与运行方式

在仓库根目录直接通过 `CGO_ENABLED=1 go run` 运行：

### 教程 01：三层套娃向量拆解与可解释性检视
```bash
go run ./examples/01_explain_tiers
```
**核心讲解点**：
- 展示 `PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256)` 中白盒直读（`whitebox`）、灰盒频谱（`greybox`）与机器指纹（`opaque`）的精确比例（详见 [`docs/DIMENSIONS.md`](../docs/DIMENSIONS.md)）。
- 现场验证 `p4x.To2x() == p2x`、`p2x.ToPVec() == pvec` 比特级前缀恒等，以及零填充正交升级 `Upgrade4x()` 对未采集协议掩码位自动置 `0`。
- 对嵌套混淆 Log4Shell + HTTP `500` + TCP 微小分片样本调用 `p4x.ExplainWhiteBox(12)`，同时跨 L7、HTTP、L4 三层打印高激活白盒指标；并对比含敏感词的英文正常句子如何激活 `[T2]suppress_prose=0.92`。

### 教程 02：模型从零训练、Holdout 评测、动态升降级与免重训增量学习
```bash
go run ./examples/02_train_and_eval
```
**核心讲解点**：
1. **特征嵌入与样本构造**：调用 `secvec.NewPayloadSample2x(label, payload, isHardNeg)` 将 JSONL 训练集与 Holdout 集转为 `128d` 样本。
2. **套娃双头 + 难负例 Focal 训练**：通过 `secvec.Train(trainSamples, cfg)` 在百毫秒内完成类内多原型球面 K-Means++、层内独立 Fisher 权重、Hard-Negative Focal MLP 与温度校准训练，并用 `secvec.Evaluate` 输出 Holdout 准确率、攻击 Macro-F1 与难负例误报率。
3. **动态升降级互操作**：调用 `model.Downgrade(64)` 裁剪出极速 64 维边缘初筛模型，调用 `model.Upgrade(256)` 零填充扩展至 256 维全栈空间。
4. **免重训增量吸收新型漏洞与模型持久化**：调用 `LearnIncrementalSlice` 吸收一条自定义新型利用载荷，经 `MarshalBinary()` / `DecodeModel()` 二进制 `.svmodel v2` 序列化重载后立即识别其同族变种。

### 教程 03：HTTP 报文解剖、串行级联漏斗与传输层全栈流水线
```bash
go run ./examples/03_http_and_wire_pipeline
```
**核心讲解点**：
1. **单遍零依赖 HTTP 解剖（`DissectHTTP`）**：自动拆解 Path 动态段、Query、Header、Cookie 与 JSON/Form 叶子参数，同时构造“单参数 + 所属 HTTP 上下文 `PVec2x`”与“整包 Max-Margin 聚合 `PVec2x`”。
2. **多分辨率串行级联（`CascadeFunnel`）**：`FastScalarGate` 秒放干净数字/UUID → `64d` 初筛 → 命中疑似敏感词时自动级联至 `128d` 结合 `suppress_prose` 与浏览器/200 上下文消除误报 → 存在 `WireInput` 时输出 `256d WireClass` 传输层定性。
3. **无监督流量聚类打标（`ClusterAndTag2x`）**：无需任何标签，直接将多条 `128d` 流量向量按业务与攻击形态自动聚簇并生成可读 `AutoTag`。

### 教程 04：万级真实代码/文章/CVE 盲测与漏报根因审计
```bash
CGO_ENABLED=1 go run ./examples/04_wild_github_audit -split=wild_holdout -show=3
```
**核心讲解点**：
- 对完全未参与训练的 `wild_holdout` 盲测集执行逐类威胁检出率（Threat Detection Recall）、精确家族命中率、真实 `.min.js` / 多语言源码 / 含代码块安全技术文章分体裁误报率（Per-Genre FPR `< 0.5%`），以及 `5KB ~ 48KB` 长文夹带攻击召回率与异常段落字节定位准确率评测；
- 自动对未报出样本（False Negatives）进行白盒维度诊断归因。

### 教程 05：超长文档零截断分段定位 + WAF/NDR 实时高频攻击源识别
```bash
CGO_ENABLED=1 go run ./examples/05_long_doc_and_waf_ndr
```
**核心讲解点**：
- 使用同一套 `DefaultEngine` 端到端对比验证四大核心能力：
  1. **30KB 生产级 `.min.js` 前端打包产物**（内含 SQL 语句、HTML 模板与 `localhost` 常量）→ `DominantGenre="minified_js"`，**零误报放行**；
  2. **20KB 含 ```` ``` ```` 漏洞复现代码块的安全技术博客** → `SensitivityBalanced` 下 `FencedAttackRatio=1.00`，**零误报放行**（对比 `SensitivityStrict` 高敏告警）；
  3. **20KB 长文第 12 段夹带真实非围栏注入** → `AnalyzeDocument` 精确定位异常段落 `[ByteStart, ByteEnd)` 字节区间与触发规则链 `DominantChain` 并拦截；
  4. **60 RPS 正常 SPA 浏览器并发会话 vs 60 RPS 伪造浏览器 UA 的高频参数 Fuzz 扫描器** → `FlowAnalysisReport.Attacker` 精准区分正常高并发流量与 `WireHighFreqFuzzer` 攻击源。

<a id="waf-ingress"></a>

### 教程 06 · 用公开 HTTP 数据训练入口 WAF 分类器

入口 WAF 可以加载三份配置。召回增强配置在低误报模型上增加按字段学习的结构和文本证据，允许部分请求提前判定，并对达到原生分数要求的请求补充复判。原配置使用 80 维快速门和 128 维原生复判。低误报配置在快速门放行后，额外从请求目标和正文提取 40 个内容特征，并结合原生分数和浅层树作二元判断。服务启动时用 `secvec.DecodeWAFCascade(reader)` 加载选定配置，多个 goroutine 可以共享模型。逐请求传入方法、原始请求目标、Content-Type 和请求体。结果中的 `Anomalous` 为最终判定，`Escalated` 表示是否执行完整复判，`RequestProbability` 是复判时的原生模型分数。各配置的召回、误报与端到端延迟见 PR 对照。[召回增强配置](06_waf_request/waf-cascade-recall.json) · [低误报配置](06_waf_request/waf-cascade-low-fp.json) · [原配置](06_waf_request/waf-cascade.json)

```sh
go build -o /tmp/secvec-waf ./examples/06_waf_request
printf '%s\n' '{"method":"GET","target":"/catalog?page=2","content_type":""}' |
  /tmp/secvec-waf score -model examples/06_waf_request/waf-cascade-recall.json
```

训练包中有四份 Parquet。每行包含来源、上游分区、标签、请求和路由组摘要、请求结构统计及 256 个 float32。前 64、128 维分别可用于两个前缀模型，128–191 为预留传输层坐标，192–255 为字节特征。快速模型的 80 维属于独立视图，前 64 个取自 192–255，另有 16 个方法、媒体类型、请求长度和查询统计。现有 Parquet 可以直接派生该视图。扩充站点、时间、会话或传输层数据时，应保留可用性标记，为新增视图重新校准门限。

使用 Python 3.12，按 `sources.json` 中的版本、文件名和 SHA-256 准备本地输入。open-appsec 使用合法流量归档，WAMM 使用解压后的 `wamm.db`。构建的中间文件包含原始请求，输出目录只保留数值特征、结构及来源元数据。已有数据包可直接从训练步骤开始。[固定输入清单与署名](06_waf_request/sources.json)

```sh
example=examples/06_waf_request
python3.12 -m venv /tmp/secvec-waf-venv
py=/tmp/secvec-waf-venv/bin/python
"$py" -m pip install -r "$example/requirements.txt"
# INPUTS 为本地源数据目录，SCRATCH 为工作目录，DATA 为新的输出目录。
for source in waf_v2 micro openappsec wamm; do
  "$py" "$example/prepare.py" --inputs "$INPUTS" --scratch "$SCRATCH" --source "$source" || exit 1
done
for action in index pool encode publish; do
  "$py" "$example/build.py" "$action" --scratch "$SCRATCH" --encoder /tmp/secvec-waf --out "$DATA" || exit 1
done
"$py" "$example/verify.py" --dataset "$DATA" --out "$DATA/audit.json"
for head in linear native boosted fast; do
  "$py" "$example/train.py" "$head" --dataset "$DATA" --out "$DATA/models" --encoder /tmp/secvec-waf || exit 1
done
"$py" "$example/cascade.py" --dataset "$DATA" --models "$DATA/models" --encoder /tmp/secvec-waf
```

主数据按路由组划分。WAMM 只用于评估。部分来源的标签经过生成或重标注。外部数据的错误率、家族召回和原生 Go 请求入口延迟见本次 PR；上线阈值需要有业务确认标签的流量来校验。[原数据来源](06_waf_request/sources.json)

低误报配置可用原 50 万条主数据和增量包重新训练。增量包内有原始行顺序对应的 40 维内容特征、新样本的 256 维请求特征与 40 维内容特征、来源、分区和许可证。读取时校验原请求 ID 的顺序摘要。`content-dimensions` 输出内容特征的固定顺序，`encode-content` 从与 `score` 相同的 JSONL 请求字段输出小端 float32。[数值增量包](datasets/waf-http-quality-v2.zip) · [新增来源与署名](06_waf_request/quality-sources.json)

```sh
unzip examples/datasets/waf-http-quality-v2.zip -d "$SCRATCH"
quality="$SCRATCH/waf-http-quality-v2"
"$py" "$example/quality_train.py" fit --base "$DATA" --quality "$quality" \
  --encoder /tmp/secvec-waf --out "$SCRATCH/candidate.json"
"$py" "$example/quality_train.py" evaluate --base "$DATA" --quality "$quality" \
  --encoder /tmp/secvec-waf --model "$SCRATCH/candidate.json" --out "$SCRATCH/quality-evaluation.json"
```

从公开输入重建增量时，先将新增清单中的文件按 `local` 路径放入 `$INPUTS`，然后使用原构建保留的 `pool.parquet` 和独立评估所需的 `wamm.parquet`。

```sh
"$py" "$example/quality_data.py" --base "$DATA" --pool "$SCRATCH/pool.parquet" \
  --inputs "$INPUTS" --scratch "$SCRATCH/quality-stage" --out "$SCRATCH/rebuilt-quality" \
  --audit-source "$SCRATCH/wamm.parquet" --encoder /tmp/secvec-waf
```


召回增强配置使用额外的 11,511 条 HTTP 请求和 38,546 条带标签文本片段。数值包记录来源、分区、形态向量与稀疏字符特征。片段保留上游标签，独立 WAMM 抽样仅供评估。[召回增量包](datasets/waf-http-recall-v3.zip) · [固定来源](06_waf_request/recall-sources.json)

```sh
unzip examples/datasets/waf-http-recall-v3.zip -d "$SCRATCH"
delta="$SCRATCH/waf-http-recall-v3"
"$py" "$example/recall_data.py" --base "$DATA" --quality "$quality" --delta "$delta" \
  --pool "$SCRATCH/pool.parquet" --quality-stage "$SCRATCH/quality-stage" \
  --encoder /tmp/secvec-waf --out "$SCRATCH/recall-views"
"$py" "$example/recall_train.py" --views "$SCRATCH/recall-views" --delta "$delta" \
  --out "$SCRATCH/recall.json"
"$py" "$example/recall_eval.py" --base "$DATA" --quality "$quality" --delta "$delta" \
  --pool "$SCRATCH/pool.parquet" --quality-stage "$SCRATCH/quality-stage" \
  --wamm-source "$SCRATCH/wamm.parquet" --waf-source "$SCRATCH/waf_v2.parquet" \
  --encoder /tmp/secvec-waf --after "$SCRATCH/recall.json"
```
