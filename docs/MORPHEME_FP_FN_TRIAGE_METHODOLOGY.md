# 基于流式语素体系的漏报（FN）与误报（FP）四步分诊治理方法论

> **状态**：实验架构规范（随 `exp/streaming-morpheme-semantic-arch` 实验 PR 引入）
> **配套脚手架**：[`cmd/secvec-morpheme-triage`](../cmd/secvec-morpheme-triage/main.go)
> **关联历史规范**：[`docs/TRAINING_FP_FN_ANALYSIS.md`](./TRAINING_FP_FN_ANALYSIS.md)

---

## 1. 核心目标：终结“见漏补正则、见误报加白名单”的维护死循环

在传统 WAF 与早期特征工程中，处理漏报（FN）与误报（FP）极易陷入两难退化：
- **修漏报时**：针对具体变形（如 `1\u0085OR\u00851=1`、`1e0UNION`、全角引号 `＇`）在各漏洞模块重复堆砌字面特判或正则，导致跨输入模式（`payload`/`query`/`form`/`json`/`http`）行为漂移、规则膨胀。
- **压误报时**：对含敏感词的正常文本（技术文档、正则规则、配置文件、日志路径、中文全角标点文本）粗暴降权或加外壳白名单，反而打开“白名单外壳夹带绕过（Wrapper Smuggling）”缺口；或者在底层特征尚未区分正负形态时强行塞入 `HardNegative` 重训，直接拉垮真实攻击的检出置信度。

引入 [`morpheme`](../morpheme/types.go) 单趟流式语素内核（`Atom -> BoundaryEvidence -> CompositeAtom -> PartialAST/GrammarIsland -> SemanticRelation -> Semantic128`）后，**任何漏报或误报工单都必须严格遵循以下正交的四步分诊决策树**，确保每一个 Bad Case 只有唯一正确的归属层。

---

## 2. 四步分诊决策树（4-Step Triage SOP）

```mermaid
flowchart TD
    Start["输入漏报 (FN) 或误报 (FP) 样本<br/>(+ 可选最小编辑距离对立样本 --contrast)"] --> Step1["Step 1: 语素与结构特征白盒 X 光归因<br/>运行 secvec-morpheme-triage"]
    Step1 --> Q_Inherent{"单载荷在形式语言上<br/>是否固有不可分？<br/>(孤立裸词 / 纯路径 / 内网IP / 运维文本<br/>且无引号逃逸、无畸形边界、无利用链)"}
    Q_Inherent -- "是 (单串无解)" --> Step4["Step 4: 上移至 URL / HTTP 上下文裁决<br/>绑定路由 / ParamLocation / HTTPProfile / EdgeGuard<br/>缺 HTTP 上下文时明确不报阻断 (Allow / Observe / Review)"]
    Q_Inherent -- "否 (存在结构/边界信号)" --> Q_Separable{"当前 Semantic128 语素特征空间<br/>是否已与对立类显著可分？"}
    Q_Separable -- "否 (表征盲区: 粘连 / 丢边界 / 未归约)" --> Step2["Step 2: 补底层语言无关语素 / 边界 / 组合归约<br/>仅补通用词法/边界/语法组合，严禁写业务字面特判<br/>(此时严禁提前调阈值或硬训模型!)"]
    Step2 --> ReCheck["重跑 Triage 验证特征可分性"] --> Step3
    Q_Separable -- "是 (表征已可分，仅分类边界偏差)" --> Step3["Step 3: 扩充最小编辑距离正负对比样本 & 模型学习/权重校准<br/>零新增硬编码规则，通过授权训练集重训或偏置校准解决"]
```

---

### Step 1：语素结构特征白盒归因（先诊断，不改代码）

对任意异常样本执行 `secvec-morpheme-triage`，逐层检查四类白盒事实（认识论 Tier 1–4）：

1. **Layer 1 基础语素（[`morpheme/atoms.go`](../morpheme/atoms.go)）**：
   - 数字、标识符、多角色符号（`-`、`<`、`/`、`=`、`|`、`.`）、中英文自然词（`AtomWord` + `ScriptHanCJK`）、混合脚本同形字（`AtomFlagMixedScriptToken`）是否被正确切分？
2. **Layer 2 一等边界证据（[`morpheme/boundaries.go`](../morpheme/boundaries.go)）**：
   - 相邻语素间的 `BoundaryEvidence` 是否保留了关键结构线索？重点核查：
     - `BoundNumIdent`（如 `1e0UNION` 零间距数词跳变）
     - `BoundControlChar` / `BoundUnicodeSeparator`（如 `\x00`、`U+0085` NEL、`U+200B` 零宽字符）
     - `BoundCommentCandidate`（如 `/**/`、`--`、`#`）
     - `BoundDecodeLayerDelta`（原始视图与 URL/JSON/HTML/Unicode 派生视图之间的边界突变）
     - `BoundHTTPField` / `StrengthTransport`（HTTP 多字段硬隔离，严禁跨字段拼出假语法）
3. **Layer 3 & 4 高级语素与局部残缺 AST（[`morpheme/reducers.go`](../morpheme/reducers.go)）**：
   - 是否归约出 `NumericComparison`、`FunctionCall`、`PipelineChain`、`ElementStart`？
   - **开闭性诊断（压误报核心）**：它是完整闭合的 `FragCompleteExpression`（如正常数学公式 `1 + 1 = 2`），还是带有外部上下文逃逸痕迹的 `FragLeftOpenFragment`（如 `' OR 1=1--` 左引号悬空）、`FragIsolatedPredicate`、`FragDetachedAttribute`（如 `" onload="alert(1)`）？
4. **Layer 5 & 7 局部语义真值与向量可分性（[`morpheme/semantics.go`](../morpheme/semantics.go)、[`morpheme/vector.go`](../morpheme/vector.go)）**：
   - 常量折叠真值（`TruthConstantTrue` / `TruthNull` / `ValRelDialectCoercion`）与字节级符号同一性（`StructSameIdentity`）是否成立？
   - 与最小编辑距离对立样本（`--contrast`）在 `Semantic128` 空间中的余弦相似度是否已明显拉开（建议 `< 0.90`）？

---

### Step 2：若“特征空间不可分” $\rightarrow$ 补通用语素 / 边界 / 组合归约（不动模型权重）

- **判定标准**：
  - 漏报样本在 `Semantic128` 中没有产生应有的边界异常或高级语素结构，或者与正常对照样本的 `Semantic128` 余弦相似度仍然极高（`>= 0.92`）。
- **为什么必须排在调模型前面（Feature-Label Hygiene 铁律）**：
  - 当正负样本在特征空间几乎重合时，直接加样本调权重或改阈值，必然造成“按下葫芦浮起瓢”（要么正常样本大面积误报，要么真实攻击置信度被 `HardNegative` 梯度压垮）。
- **准入红线**：
  - **允许**：补充语言无关的字符编码折叠、边界类别、通用操作符优先级归约、局部残缺语法片段标记（一次修改，所有漏洞家族与五种输入模式同步受益）。
  - **禁止**：在 `morpheme` 内核中硬编码具体业务路径、特定攻击工具名或针对单条测试样本的字符串特判。

---

### Step 3：若“特征空间已可分，但判错了” $\rightarrow$ 调整样本权重 / 扩充对比语料学习优化模型（不写新规则）

- **判定标准**：
  - `secvec-morpheme-triage` 显示 `Semantic128` 已经清晰提取出区分特征（例如：漏报样本已激活 `frag_left_open_breakout`、`rel_truth_constant_true`、`bound_decode_layer_delta` 或高显著度 `GrammarIsland`；误报样本已显示高 `lang_prose_doc_affinity` / `doc_markdown_fence_context` 且零破闭合残片），与对立样本余弦距离已拉开，但分类器打分偏低或误判。
- **标准动作**：
  1. **零新增硬编码规则**，保持扫描器精简与高吞吐；
  2. 在**合规授权训练集**（严禁触碰 `evaluation_only` / `training_eligible=false` 盲测集！）中按模板分组补充**最小编辑距离正负对比对（Contrastive Pairs）**：每补充正常难负例（如业务 DSL、PromQL、正则、多语言文案），同步配对同外壳下注入真实逃逸结构的正样本；
  3. 通过 [`trainer.go`](../trainer.go) 执行离线重训或 Neyman-Pearson 类别偏置校准。

---

### Step 4：若“单载荷形式语言固有不可分” $\rightarrow$ 强制要求 URL / HTTP 上下文，否则不报阻断

- **判定标准**：
  - 输入本身在词法与语法上是完全合法且无逃逸痕迹的短标量、标识符、路径或运维文本，典型包括：
    1. **孤立单 Token 裸词**：`id`、`whoami`、`ping`、`select`、`like`、`java.lang.Object`（无管道、无分号、无命令替换、无编码混淆边界）；
    2. **纯路径 / 主机地址字面量**：`/var/log/nginx/access.log`、`C:\Windows\Temp\a.log`、`127.0.0.1:8080`、`image_001.png`（无 `../` 越界序列、无 NUL 截断）；
    3. **合法高危业务文本**：管理员在策略接口提交的正则表达式 `^[a-z0-9]+$`、Suricata/YARA 规则、数据库迁移脚本或标准日志行。
- **标准动作（克制裁决原则）**：
  1. **严禁**将此类裸词或正常路径强行塞入单 Payload 攻击训练集，也**严禁**下调全局告警阈值；
  2. 将判定职责上移至 HTTP 上下文层（[`http_inspect.go`](../http_inspect.go)、[`http_shadow.go`](../http_shadow.go)）与多请求行为层（[`edge_guard.go`](../edge_guard.go)）：
     - 核查 **URL 路由契约（`HTTPProfile`）**、**参数位置（`LocPath` / `LocQuery` / `LocHeader` / `LocCookie` / `LocBody`）** 与 **字段语义角色（`HTTPRole`）**；
     - 或结合同源 IP 滑动窗口高频探测特征（`EdgeGuard`）聚合判定；
  3. **缺省不报原则**：当调用方仅提供孤立 Payload 而无 URL / HTTP 上下文支撑时，阻断层（Shadow `WouldBlock` / WAF Block）**必须保持克制不报**（仅保留 `Allow` / `Observe` 或低优先级离线 `Review` 标签）。

---

## 3. 排查脚手架 `secvec-morpheme-triage` 使用指南

### 3.1 单样本漏报 / 误报 X 光分诊

```bash
# 1. 排查宽字符/控制符绕过漏报 (FN)
go run ./cmd/secvec-morpheme-triage \
  -mode query \
  -expected attack \
  -input "1%c2%85OR%c2%851=1"

# 2. 排查正常数学/业务表达式或中文全角标点误报 (FP)，并附带最小编辑距离攻击对照
go run ./cmd/secvec-morpheme-triage \
  -mode payload \
  -expected benign \
  -input "1 + 1 = 2" \
  -contrast "' OR 1 + 1 = 2--"

# 3. 排查单 Token 裸词或正常日志路径（自动识别需走 Step 4 HTTP 上下文裁决）
go run ./cmd/secvec-morpheme-triage \
  -mode payload \
  -expected benign \
  -input "/var/log/nginx/access.log"
```

### 3.2 完整 HTTP 原始报文多字段隔离分诊

```bash
go run -tags minirehs_regions ./cmd/secvec-morpheme-triage \
  -mode http \
  -expected benign \
  -file ./testdata_req.raw \
  -json
```

使用 `-tags minirehs_regions` 时，`surface=http_detector` 给出正式 HTTP 检测结果和 Shadow 动作。默认构建的 `surface=field_proxy` 只提供参数级诊断。Query、表单、JSON 单值模式直接传入字段内容。若要复核整个请求，请使用上面的完整 HTTP 命令。

语素恢复只分析可定位的 Query 和 Body 参数值。每个字段独立归约，通过 `InsertTransportBoundary()` 清空跨字段语法状态。请求头、Cookie、文件和参数名不参与恢复。优先展示本次裁决归属字段。找不到归属字段时，工具会把显著度最高的候选标记为 `attributed=false`。

`localized_span` 使用原始输入的半开字节区间。HTTP 的 `field.wire_span` 是整个值在请求中的范围，语素、局部表达式、运算符和操作数的跨度相对该值起算。若提供 `-contrast`，请给出同一字段的对立值，保持传输格式一致。任何超限都需单独复核。保留原始标签和分母，不能把复核计作命中或已确认的正常流量。

### 3.3 批量 JSONL 回归分诊汇总

```bash
# 输入每行格式: {"id":"case-1","mode":"query","expected":"attack","input":"...","contrast":"..."}
go run ./cmd/secvec-morpheme-triage -jsonl ./badcases.jsonl -json
```

批量模式会自动将所有失败用例按 **`STEP_2_EXTEND_MORPHEME_REDUCTION`**、**`STEP_3_CALIBRATE_OR_TRAIN_MODEL`**、**`STEP_4_REQUIRE_URL_HTTP_CONTEXT_OR_ABSTAIN`** 三桶归类统计，直接生成下一轮迭代的工程任务单。
