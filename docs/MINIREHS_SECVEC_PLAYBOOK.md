# minirehs 与 SecVec 的早期扫描器设计

> 本文保存早期拆仓时的设计草案，用于理解组合子、流式状态和长文分段的设计取舍。伪代码与当时的接口名可能已发生变化。当前安装要求、CGO 和 Pure-Go 支持范围见 [v0.3.0 使用说明](../README.md)。依赖版本以 [go.mod](../go.mod) 为准。

## 组合子与状态机

### Go 原生组合子 API 设计（零文本 DSL，纯 Go 结构体编码）

提供以下核心导出类型与构造器：

```go
package ragel

import "github.com/yaklang/minirehs"

type (
    ChainID     uint16
    CategoryID  uint8       // 一级算子语法类别 [0..MaxCategories-1]，用于二级转移频度统计
    ContextFlag uint16      // 状态机内联上下文位掩码（如代码块围栏、HTML code/pre、多行注释）
)

const (
    MaxCategories            = 16
    CtxMarkdownFence ContextFlag = 1 << 0 // ``` 或 ~~~ 代码围栏
    CtxHTMLCodeBlock ContextFlag = 1 << 1 // <code>...</code> 或 <pre>...</pre>
    CtxBlockComment  ContextFlag = 1 << 2 // /* ... */
)

// Expr 是所有原子算子与复合状态图节点的统一 Go 接口（纯编译期 AST 节点）。
type Expr interface {
    isRagelExpr()
}

type Builder struct { /* 驻留算子池、规则链定义、门控定义 */ }

func NewBuilder() *Builder

// 1. 原子算子构造器（内部按 (canonicalExpr, flags) 自动 Hash-Consing 去重合并！）
func (b *Builder) Lit(s string) Expr
func (b *Builder) LitI(s string) Expr
func (b *Builder) AnyLit(lits ...string) Expr
func (b *Builder) AnyLitI(lits ...string) Expr
func (b *Builder) Re(expr string, flags minirehs.Flag) Expr

// 为算子绑定一级语法族（命中该算子时参与 Bigram[prevCat][currCat] 二级转移计数）
func (b *Builder) Cat(cat CategoryID, e Expr) Expr

// 2. Ragel 风格组合子（直接写在 Go 代码中）
func Seq(items ...Expr) Expr              // 顺序串联：r1 -> r2 -> ... -> rN
func Alt(branches ...Expr) Expr           // 并联分支：r1 | r2 | ...（编译期自动提取共同入口）
func Opt(e Expr) Expr                     // 可选节点：e?
func Gap(maxBytes int) Expr               // 相邻检查点之间的最大字节跨度约束（默认如 64B）
func Step(e Expr) Expr                    // 显式推进深度检查点：命中即推进该链 Depth 阶梯

// 3. Ragel 状态图门控动作（与业务算子编译进同一个 minirehs.Database，单趟扫描内联切换状态！）
func (b *Builder) GateToggle(flag ContextFlag, e Expr)
func (b *Builder) GateEnter(flag ContextFlag, e Expr)
func (b *Builder) GateExit(flag ContextFlag, e Expr)

// 4. 注册一条命名规则链 R_m
func (b *Builder) Chain(name string, group CategoryID, steps ...Expr) ChainID
```

### 三阶段编译算法（`Builder.Compile` -> `minirehs.Database` + 扁平转移表）

`func (b *Builder) Compile(opts ...minirehs.Option) (*Program, error)` 必须完成以下三步编译：

1. **Pass 1 —— 跨规则算子去重合并（Operator Interning）**：
   - 将 `Lit` / `AnyLit` 规范化为转义后的最小非捕获正则（对共享前缀的字面量集合做前缀提取，如 `(?:union|update)`，便于 `minirehs` 提取必需字面量喂给 Teddy SIMD）。
   - 维护 `internMap[patternKey]minirehs.PatternID`：若规则 #N、#M、#X 都引用了同一算子（如引号、SQL 注释、`select`、函数括号），它们在底层 `minirehs.Database` 中**只编译一次，共享唯一 `PatternID`**。
2. **Pass 2 —— 局部无检查点子图正则融合（Sub-graph Regex Fusion）**：
   - 若 `Seq` / `Alt` / `Opt` 子树内部**不含独立的 `Step` 深度采样点**且 `Gap` 小于局部上限（如 `<= 48` 字节，且 Flags 一致、不含冲突 PCRE2 构造），编译器自动将其内联融合为单条正则（如 `(?:union(?:/\*[\s\S]{0,32}?\*/|\s){1,16}select)`）下推给 `minirehs.Compile`。
   - 这样可直接利用 `minirehs` 的 Teddy SIMD + Rose-lite 双向锚定窗口（`mvs_bicover.go`）在底层 C99/DFA 内一次完成局部序列确认。
3. **Pass 3 —— 共享第一入口的前缀状态自动机（Shared-Entry Progression Automaton）**：
   - 将每条规则链 $R_m$ 展开为检查点序列 $S_{m,0}, S_{m,1}, \dots, S_{m,L_m-1}$（每步对应一组可触发的 `PatternID` 及与上一步的最大允许间隔 `maxGap`、最小偏移约束）。
   - 构建**零指针扁平 CSR 索引表**（编译后只读、多协程安全共享）：
     - `patternMeta[PatternID]`：记录该算子的 `CategoryID`、门控动作 `(gateOp, ContextFlag)`、以及它在 `entryTable` 和 `advanceTable` 中的起止切片偏移；
     - `entryTable`（**共同第一入口索引**）：当 `PatternID` 命中时，$O(1)$ 定位所有以该算子作为第一入口（$S_{m,0}$）的规则链，直接激活对应链状态 `step = 1`；
     - `advanceTable`：对仅处于活跃状态的规则链实例，检查 `match.From - prevTo <= maxGap`（允许 `-2 <= match.From - prevTo` 容忍轻微边界重叠），满足则推进到下一步 `step + 1`，实时更新该链本次扫描达到的最大步数 `maxStepReached[m]`；到达终点 $L_m$ 时递增 `fullHits[m]`（并根据命中时刻的 `ctxMask` 分别计入 `FencedHits[m]` 或 `UnfencedHits[m]`）。
   - 底层调用 `minirehs.Compile(patterns, ...)` 时强制确保定位模式开启（默认 `minirehs.WithReportLocation(true)`，后端默认 `Auto` 或按选项指定支持精确 `[From, To)` 的后端）。

### 单趟扫描执行与有序性保障（关键细节！）

```go
type Program struct {
    db         minirehs.Database
    numChains  int
    chainNames []string
    totalSteps []uint8
    // 只读扁平 CSR 转移表 ...
}

type Scratch struct {
    rehsScratch *minirehs.Scratch
    hitBuf      []minirehs.Match
    // 复用的零分配状态数组（按 numChains 预分配）:
    ChainDepth       []float32 // [0..numChains-1] 归一化推进深度 maxStep / totalSteps ∈ [0, 1]
    ChainHits        []uint16  // 完整走完链全程的命中次数
    UnfencedDepth    []float32 // 仅在非代码围栏（裸文本/裸参数）中达到的最大推进深度！
    UnfencedHits     []uint16  // 非围栏完整命中次数
    FencedHits       []uint16  // 落在 ``` / <code> 围栏内的命中次数
    CatHits          [MaxCategories]uint16
    Bigram           [MaxCategories][MaxCategories]uint16 // 二级算子转移频度矩阵
    TotalFenceToggles uint16
}
```

> **工程红线（Match 流有序性）**：
> `minirehs.Database.Scan` 在多桶 Teddy 或主引擎 + fallback 复合模式下，回调产出的 `Match{ID, From, To}` **不一定天然按 `From` 全局单调递增**。
> 因此 `Program.ScanWithContext(data []byte, initCtx ContextFlag, sc *Scratch) (endCtx ContextFlag, err error)` 内部必须：
> 1. 先将回调命中收集进预分配的 `sc.hitBuf[:0]`（对 `From < 0` 的纯存在性 PCRE2 兜底命中单独标记处理）；
> 2. 若检测到 `hitBuf` 存在逆序（单趟检查仅需一次比较），立即原地按 `(From asc, To asc, ID asc)` 排序（小切片插入排序，零堆分配）；
> 3. 在严格按字节偏移递增的 `hitBuf` 上单趟线性推进：`切换 Gate 上下文位 -> 累加 CatHits 与 Bigram[prevCat][cat] -> 推进 advanceTable 与 entryTable`。
> 4. 支持跨分段传入 `initCtx` 并返回 `endCtx`（使超长 Markdown 文章跨段落的 ```` ``` ```` 围栏开闭状态无缝衔接！）。


## 在 SecVec 中的应用

### 用 `minirehs/ragel` 重构 `secvec` 载荷编译扫描器

彻底移除 `payload_embed.go` 中不断膨胀的手写 `countSubstrings` 循环，改为进程初始化（`sync.Once`）预编译一个全局只读 `*ragel.Program` + `sync.Pool` 管理的 `*ragel.Scratch`（保证无锁并发安全且零分配复用）：

1. **定义 12 个一级算子类别（`CategoryID`）用于二级频度谱 `Bigram[12][12]`**：
   - `CatQuoteDelim`（引号/反引号定界）
   - `CatLogicComp`（布尔逻辑/比较算子 `and/or/xor/=/!=/like`）
   - `CatSQLVerb`（SQL DML/DDL/联合查询核心词）
   - `CatSQLFuncSys`（SQL 延时/报错/系统元数据函数）
   - `CatMarkupTag`（HTML/XML/SVG/Script 标签结构）
   - `CatEventProto`（DOM 事件属性 `on*=` 与伪协议 `javascript:/vbscript:/data:`）
   - `CatShellMetaBin`（Shell 管道/命令替换与 OS 敏感二进制/路径）
   - `CatTemplateJNDI`（模板表达式定界与 JNDI/EL 反射链）
   - `CatDeserGadget`（Java/Fastjson/PHP/Pickle 反序列化魔数与类链）
   - `CatJSCodeStruct`（JS/源码语法骨架 `function/=>/var/let/const/return/import/class`）
   - `CatDocProseStruct`（Markdown/HTML 排版块标签 `<p>/<div>/<h1..6>/<ul>` 与散文标点）
   - `CatEncodeComment`（内联注释 `/**/`、`--`、编码转义簇）
2. **编写 40+ 条共享入口的 Go 原生 Ragel 规则链**：
   - 每类攻击原语（`DimPrimSQLDML`..`DimPrimPromptInj` `[24..39]` 及 `Dim2xSubSQLiUnionStack`..`Dim2xFormatProtoAnomaly` `[64..75]`）不再靠粗糙子串计数，而是由对应规则链的 **`ChainDepth[m]`（部分推进深度）+ `ChainHits[m]`（完整命中密度）+ `Bigram` 二阶耦合项** 联合驱动！
   - 良性体裁抑制器（`Dim2xSuppressProse`..`Dim2xSuppressCleanStruct` `[76..81]`）同样由编译进同一 `minirehs.Database` 的代码链、压缩 JS 链、文档标签链与围栏门控比率同步算出，真正实现**一次字节扫描算出全维度深度矩阵**。
3. **双视图扫描（Raw + Canonical Decoded）**：
   - 对当前分段若检测到存在编码特征（`%XX`、`\u00XX`、`&#xXX;`、Base64 内嵌载荷），对解码后的 `normBuf` 复用同一个 `ragel.Scratch` 再跑一次极速 `prog.Scan`，取 `max(rawDepth, decodedDepth)`，既防多层编码绕过，又对无编码纯文本（如普通 `.min.js` 和长文章）保持**严格单次扫描**！

### 零拷贝语法感知超长分段器（新建 `segmenter.go` + `document.go`）

彻底解决旧版 `maxScanWindow = 1024` 丢弃长文中段、以及无法区分“超长技术文章 / `.min.js` / 源码文件 / 夹带攻击”的核心痛点：

1. **不断词、不破引号的语法感知切分器 `SplitSegments(raw []byte, maxSegBytes int) []SegmentSpan`**：
   - 当 `len(raw) <= 1536` 时：直接作为单个 `SegmentSpan{0, len(raw)}` 处理，零切分开销。
   - 当 `len(raw) > 1536` 时（推荐目标段长 `target = 2048B`，硬上限 `hardMax = 4096B`）：
     - **优先级 1（Markdown/HTML 围栏与自然段边界）**：跟踪 ```` ``` ```` / `~~~` / `<pre`..`</pre>` 边界与双换行 `\n\n`，让每个代码块示例与自然散文段各自独立成段，并通过 `Program.ScanWithContext` 跨段传递 `ContextFlag`。
     - **优先级 2（单行超长 `.min.js` / 大 JSON 括号与引号安全切分）**：扫描时维护 `inSingleQuote / inDoubleQuote / inTemplateLit / escaped` 与 `braceDepth / bracketDepth / parenDepth`。当段长达到 `target` 后，在**引号之外**遇到语句或对象分隔点（优先顶层或低深度 `;`、`},`、`};`、`]\n`、`\n`）处切刀，**绝不把任何标识符、字符串常量或攻击关键字从中间劈断**。
2. **新增敏感度档位与段落级异常定位导出 API**：

   ```go
   type SensitivityProfile uint8

   const (
       SensitivityBalanced       SensitivityProfile = iota // 默认：WAF/NDR 通用，抑制纯 .min.js / 源码 / 文章围栏示例，检出非围栏夹带攻击
       SensitivityStrict                                   // 高敏档：纯标量/表单接口使用，围栏内高深度攻击链同样触发告警
       SensitivityCodeAndDocSafe                           // 文档/代码安全档：富文本编辑器、代码仓库、AI 知识库场景专用
   )

   type SegmentFinding struct {
       Index          int     `json:"index"`
       ByteStart      int     `json:"byte_start"`
       ByteEnd        int     `json:"byte_end"`
       InCodeFence    bool    `json:"in_code_fence"`
       AttackScore    float32 `json:"attack_score"`
       MaxChainDepth  float32 `json:"max_chain_depth"`
       DominantChain  string  `json:"dominant_chain"`
       Vec            PVec2x  `json:"-"`
   }

   type DocumentReport struct {
       AggregatedVec       PVec2x           `json:"aggregated_vec"`
       DominantGenre       string           `json:"dominant_genre"` // "attack" | "minified_js" | "source_code" | "tech_article" | "structured" | "prose"
       SegmentCount        int              `json:"segment_count"`
       MinifiedJSCoherence float32          `json:"minified_js_coherence"`
       SourceCodeCoherence float32          `json:"source_code_coherence"`
       FencedAttackRatio   float32          `json:"fenced_attack_ratio"`
       OutlierContrast     float32          `json:"outlier_contrast"`
       Findings            []SegmentFinding `json:"findings,omitempty"`
   }

   func AnalyzeDocument(raw []byte, profile SensitivityProfile) DocumentReport
   func EmbedPayloadWithProfile(raw []byte, profile SensitivityProfile) PVec2x
   ```

3. **四大易混体裁的跨段聚合数学逻辑（确保 `EmbedPayload` / `EmbedPayload2x` 严格前缀恒等）**：
   - **`.min.js` 压缩混淆代码 vs 恶意混淆攻击（JSFuck / Packer / 注入）**：
     - 真实 `.min.js`（Webpack/Vite/Rollup/Monaco/Forge）：几乎每个 Segment 都呈现高且平稳的 `CatJSCodeStruct` 链命中（段间变异系数 CV 极低）、高括号配平度、极低 `UnfencedAttackChainDepth`（偶发 `select`/`delete`/`script` 字符串皆处于闭合引号或属性访问 `.select()` 上下文中）-> 强激活 `Dim2xSuppressMinifiedJS`。
     - 恶意 JS 混淆载荷（`eval(function(p,a,c,k,e,d)...)`、JSFuck `(![]+[])`、DOM 窃密 `document.cookie` 外带）：触发 `Dim2xEvasionPackerObfusc` 与 `Dim2xSubXSSDOMSink` 复合链，显式阻断 `Dim2xSuppressMinifiedJS`。
   - **工程源代码文件 vs WebShell / 代码注入**：
     - 工程源码具有跨段一致的模块声明链（`package/import/#include/func/class/interface`）与缩进/花括号树平衡 -> 激活 `Dim2xSuppressSourceCode`；而 WebShell 具有超短高熵执行汇（`eval($_POST[...])`、`Runtime.getRuntime().exec`、`cmd /c`）无完整工程模块上下文。
   - **超长技术安全文章 vs 长文夹带攻击**：
     - 若文章共 $K$ 段，攻击链命中高度集中在 `InCodeFence == true` 的代码示例段（`FencedAttackRatio >= 0.80`），且所有 `InCodeFence == false` 的正文段均呈现高散文熵与低 `UnfencedDepth` -> 在 `SensitivityBalanced` / `SensitivityCodeAndDocSafe` 下以正文特征 + `Dim2xSuppressArticleHTML` 为主，不误报；
     - **夹带检出**：一旦任意一个**非围栏段**（或 JSON/表单中的异常段）出现高 `UnfencedDepth` 离群峰值（`OutlierContrast = maxUnfencedScore - medianSegScore` 显著升高），聚合器直接采用该最高危异常段的 L7 核心特征生成 `PVec(64)` 与 `PVec2x(128)`（严格保持 `p2x.ToPVec() == pvec` 比特级恒等！），并在 `DocumentReport.Findings` 中精确返回该异常段的 `[ByteStart, ByteEnd)`！

---
