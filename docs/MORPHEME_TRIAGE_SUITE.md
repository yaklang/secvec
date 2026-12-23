# SecVec 语素全链路诊断、自动根因聚类与持续优化方法论

> v0.4.0 保留原有 secvec-morpheme-triage 命令。使用 secvec-triage 做离线聚类和快照对比。HTTP 原生回放请使用 go run -tags minirehs_regions ./cmd/secvec-triage，默认构建仅提供字段代理。B0 到 B6 展示特征和模型信号，告警以当前检测器为准。跨版本比较应使用相同构建参数、输入及层级，旧快照缺少输入摘要时请重新生成。归因和优先级需要用对照样本核实。

> **状态**：实验架构规范（随 `exp/morpheme-semantic-arch-v1` 实验 PR #25 引入）
> **核心离线引擎**：[`triage`](../triage/types.go)（零在线热路径开销，100% 兼容既有 `.svmodel`）
> **研发与 Agent CLI**：[`cmd/secvec-triage`](../cmd/secvec-triage/main.go)

---

## 1. 设计目标：终结“见漏补正则、见误报加白名单”的维护死循环

传统 WAF 规则与特征迭代面临高昂的单样本排障成本与退化风险：
- **修漏报（FN）时**：针对单条变形（全角字符、C1 控制符 `U+0085`、`1e0UNION`、算术恒真变形）在具体漏洞模块堆砌字面特判，导致跨输入模式（`payload`/`query`/`form`/`json`/`http`）不一致与特征膨胀。
- **压误报（FP）时**：对含敏感词的正常正则、运维配置、日志路径或技术文档粗暴加外壳白名单，打开“白名单外壳夹带绕过（Wrapper Smuggling）”缺口；或在底层表征尚未拉开前强塞 `HardNegative` 重训，直接拉垮真实攻击置信度。

`triage` 与 `secvec-triage` 将单趟流式语素内核（`Atom -> BoundaryEvidence -> CompositeAtom -> PartialAST/GrammarIsland -> SemanticRelation -> Semantic128`）、`minirehs` 语法轨迹、`PVec2x` 白盒原语/抑制器平衡以及 `B0..B6` 渐进消融串联成一套**自动化白盒诊断与 ROI 排序系统**。输入一批错误样本，工具自动回答：
1. **哪里出了问题**（8 阶段全链路追踪与最早语义偏差阶段 `S0..S7`）；
2. **为什么出问题**（五维正交特征可分性归因 + 授权语料最小差异正负对照检索）；
3. **影响多少样本**（跨攻击家族共性根因聚类、代表性 Medoid 与最短最小复现样本提取）；
4. **应该优先改哪一层**（基于覆盖规模、跨族杠杆率、近邻碰撞回归风险与实现成本的 ROI 排序）；
5. **如何验证修复收益且零退化**（`B0..B6` 消融瀑布、快照增量回放与阻断级退化门禁）。

---

## 2. 八阶段全链路可观测性与五维根因决策树

```mermaid
flowchart TD
    In["输入单条或批量 FP / FN 样本"] --> Trace["8 阶段全链路白盒追踪 (S0..S7)<br/>+ 授权训练集最小差异正负对照检索"]
    Trace --> Ctx{"S0: 单载荷在形式语言上<br/>是否固有不可分？<br/>(孤立裸词 / 纯路径 / 内网地址)"}
    Ctx -- "是" --> RC5["RC_MISSING_BUSINESS_CONTEXT<br/>Step 4: 上移至 URL / HTTPProfile / EdgeGuard<br/>无上下文时克制不报阻断"]
    Ctx -- "否" --> Lex{"S1/S2: 基础语素或一等边界<br/>是否丢失折叠 / 零间距 / 控制符切分？"}
    Lex -- "是" --> RC1["RC_LEXICAL_ATOM_GAP<br/>Step 2 (Layer 1/2): 补通用字符折叠与边界切分"]
    Lex -- "否" --> Syn{"S3/S4: 高级语素或局部残缺 AST<br/>是否漏归约或产生伪破闭合？"}
    Syn -- "是" --> RC2["RC_STRUCTURAL_REDUCTION_ERROR<br/>Step 2 (Layer 3/4/5): 补通用归约栈与闭合配平"]
    Syn -- "否" --> Proj{"S5: 局部语法岛在定长向量中<br/>是否被长文本稀释或被抑制器误压制？"}
    Proj -- "是" --> RC3["RC_FEATURE_PROJECTION_LOSS<br/>Step 2 (Layer 7): Top-K 语法岛池化 / 反夹带熔断"]
    Proj -- "否 (表征已显著可分)" --> RC4["RC_MODEL_CLASSIFICATION_BIAS<br/>Step 3 (S6/S7): 零新增硬编码规则!<br/>成对补充对比训练样本或统一裁决门禁"]
```

### 五维根因分类与工程红线对照表

| 根因类别 (`RootCauseCategory`) | 最早偏差阶段 | 对应治理步骤 (`TriageStep`) | 允许的标准工程动作 | 严禁触碰的反模式护栏 |
| --- | :---: | :---: | --- | --- |
| **`RC_LEXICAL_ATOM_GAP`**<br/>语素与边界表达不足 | `S1_LexicalAtoms`<br/>`S2_BoundaryEvidence` | `STEP_2_EXTEND_MORPHEME_REDUCTION` | 在 `morpheme/atoms.go`、`boundaries.go`、`derived_stream.go` 补充语言无关兼容折叠、控制符/零间距边界 | 严禁把每种全角/控制符变形写进具体漏洞正则，严禁此时训模型 |
| **`RC_STRUCTURAL_REDUCTION_ERROR`**<br/>语法与局部 AST 归约错误 | `S3_CompositeReduction`<br/>`S4_PartialASTSemantics` | `STEP_2_EXTEND_MORPHEME_REDUCTION` | 在 `morpheme/reducers.go`、`semantics.go` 补充通用操作符归约、引号闭合消歧与六值常量折叠 | 严禁未校验 `LeftOpen/Breakout + ConstantTrue` 就直接对 `CompositeAtom` 告警 |
| **`RC_FEATURE_PROJECTION_LOSS`**<br/>特征投影稀释或抑制冲突 | `S5_FeatureProjection` | `STEP_2_EXTEND_MORPHEME_REDUCTION` | 在 `morpheme/vector.go`、`payload_embed.go` 增强 Top-K 语法岛 Max-Pooling 或高置信岛反夹带熔断 | 严禁通过全局放行技术文本外壳或粗暴拉高全局权重抵抗稀释 |
| **`RC_MODEL_CLASSIFICATION_BIAS`**<br/>模型分类或裁决门槛偏差 | `S6_ModelClassification`<br/>`S7_DecisionPolicy` | `STEP_3_CALIBRATE_OR_TRAIN_MODEL` | **零新增扫描器规则**；在合规授权训练集补充最小差异正负对比对重训，或统一跨模式告警晋升门禁 | **严禁**将 `evaluation_only` / `training_eligible=false` 评测集混入训练或调参 |
| **`RC_MISSING_BUSINESS_CONTEXT`**<br/>缺失 HTTP / 业务上下文 | `S0_InputFramingContext` | `STEP_4_REQUIRE_URL_HTTP_CONTEXT_OR_ABSTAIN` | 绑定 HTTP 路由契约（`HTTPProfile`）、参数位置（`ParamLocation`）或 `EdgeGuard` 同源 IP 多请求窗口 | **严禁**将 `id`、`whoami`、`/var/log/...` 等孤立裸词/纯路径塞入单串正样本或降全局阈值 |

---

## 3. 三轴独立完整性与置信度诊断（防止不完整分析被误判为安全）

针对截断、非连续边界、HTTP 多字段隔离与资源预算溢出，`CompletenessProfile` 严格独立输出三个 $[0, 1]$ 指标：
1. **`AnalysisCompleteness`（分析完整性）**：衡量输入是否在有界预算（`MaxInputBytes`、`MaxAtoms`、`MaxComposites`、`MaxStackDepth`、`MaxDecodeBytes`）内完整扫描完毕，无溢出（`HasResourceOverflow=false`）且无末尾转义截断（`IsTruncated=false`）。
2. **`EvidenceCompleteness`（证据完整性）**：衡量观测到的语法结构本身是完整闭合表达式（`CompleteExpression`），还是左开逃逸残片（`LeftOpenFragment` / `DetachedAttribute`）、跨越低置信注释/控制符边界或经派生解码层还原；在 `-mode http` 下同步校验多字段 `TransportBoundary` 隔离，断言 `CrossFieldLeakage == false`。
3. **`DecisionConfidence`（判定置信度）**：基于基线与侧车模型的分类边界裕度、多语言歧义/冲突度折算，并受 `AnalysisCompleteness` 硬上界约束——**当资源溢出导致分析不完整时，置信度自动受限且路由至 `Incomplete + Review`，绝不给出高置信度安全放行**。

---

## 4. CLI 研发与 Agent 工作流速查

### 4.1 单样本全链路 X 光 + 自动最小差异正负对照

默认开启 `-auto-contrast=true`，即使不手动提供 `-contrast`，也会自动从严格隔离的授权训练语料索引中检索最相似的对立类样本与同类锚点，拆解 **`SEPARATING`（区分特征）**、**`MISSING`（缺失特征）**、**`CONFLICTING`（冲突抑制/原语特征）** 与 **`COLLIDING`（无区分力重叠特征）**：

```bash
# 1. 诊断 C1 控制符混淆漏报 (自动定位 S2_BoundaryEvidence -> RC_LEXICAL_ATOM_GAP)
go run ./cmd/secvec-triage \
  -mode query \
  -expected attack \
  -input "1%c2%85OR%c2%851=1"

# 2. 诊断正常公式 vs 引号逃逸恒真注入的最小差异可分性
go run ./cmd/secvec-triage \
  -mode payload \
  -expected benign \
  -input "1 + 1 = 2" \
  -contrast "' OR 1 + 1 = 2--"

# 3. 诊断完整 HTTP 原始报文的多字段 TransportBoundary 硬隔离
go run ./cmd/secvec-triage \
  -mode http \
  -expected benign \
  -file ./testdata_req.raw
```

### 4.2 批量错误样本跨族根因聚类与 ROI 优先级规划

支持直接读取自定义 JSONL（`{id, mode, expected, input}`）或 `secvec-corpus` 离线评估集 `records.jsonl`：

```bash
# 输出按 ROI (覆盖样本数 × 跨家族杠杆 × 低回归风险 / 实现成本) 排序的根因簇、Medoid、最短复现样本及 B0..B6 消融瀑布
go run ./cmd/secvec-triage \
  -jsonl /path/to/badcases_or_records.jsonl

# 输出机器可读 JSON 供自动化 Agent 消费
go run ./cmd/secvec-triage \
  -jsonl /path/to/badcases_or_records.jsonl \
  -omit-cases-json \
  -json
```

### 4.3 增量回放、层间消融差异与历史零退化门禁

```bash
# 1. 直接比较两个消融层级在批量集上的逐样本收益与退化 (FixedFN / EliminatedFP / LostHits / NewFP / FamilyDrift)
go run ./cmd/secvec-triage \
  -jsonl ./regression.jsonl \
  -compare-tiers B0,B6 \
  -fail-on-regression

# 2. 保存修改前基线快照，并在代码/模型迭代后执行阻断级退化检查
go run ./cmd/secvec-triage -jsonl ./regression.jsonl -tier B0 -save-snapshot ./snap_before.json
go run ./cmd/secvec-triage -jsonl ./regression.jsonl -tier B5 -diff-baseline ./snap_before.json -fail-on-regression
```

### 4.4 离线授权语料工具自验证基准

```bash
go run ./cmd/secvec-triage \
  -eval-benchmark \
  -corpus-dir /path/to/secvec-corpus
```

量化输出训练/评测严格零泄漏证明、五维根因定位准确率、4 步 SOP 分流准确率、离线对抗集聚类压缩率、单次修复覆盖率、单样本微秒级诊断耗时与 6 类注入退化场景的回归捕获率。
