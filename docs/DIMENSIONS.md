# `secvec` 256 维三层套娃向量：可解释性标注与核心算法白皮书

> **维护契约（Single Source of Truth）**：本文档与 [`dims.go`](../dims.go) 中的 `AllDimSpecs()` 保持严格一一对应，并受单元测试 `TestDimensionDocSync` 自动守护——任何对 `0..255` 维名称、层级或可解释性分类的修改，必须同步更新本文档，否则 `go test ./...` 将直接报错失败。

---

## 1. 全局设计总览：哪些维度可解释，哪些不可解释？

`secvec` 采用**协议栈嵌套套娃（Matryoshka）架构**：

$$\text{PVec}(64) \subset \text{PVec2x}(128) \subset \text{PVec4x}(256)$$

我们将全部 `256` 个坐标严格划分为三类**可解释性等级（`Interpretability`）**：

1. **`whitebox`（白盒显式可直读，值域 `[0.0, 1.0]`）**：每个维度对应一个人类安全专家一眼能读懂的物理量、语法异常度或安全原语强度，`0` 代表无该特征，越接近 `1` 特征越显著。
2. **`greybox`（灰盒半可解释序列频谱，值域 `[-1.0, 1.0]`）**：对语法词性跳转、HTTP 结构块顺序或数据包方向×长度转移矩阵做固定 Walsh-Hadamard 正交压缩后的频谱分量。**人眼无法直接心算单个浮点数的字面含义**，但其数学物理意义明确——代表输入流的“语法/交互节奏心电图”，用于抓无关键字变形绕过。
3. **`opaque`（黑盒机器全息指纹，块内单位 L2 范数 `[-1.0, 1.0]`）**：基于 SplitMix64 带符号随机哈希（Signed Feature Hashing / Johnson-Lindenstrauss Sketch）将成百上千个字节 N-gram、跳字（Skip-gram）或路由/协议骨架词元叠加投影到定长桶中。**人类完全不可直读**，但根据 JL 保距引理，任意未知 0-day 载荷或同族 API 只要共享局部子串/结构片段，在这组维度上的余弦相似度就会天然聚拢——**它是无监督聚类（`ClusterAndTag`）与小样本增量学习（`LearnIncremental`）的核心底座**。

### 三种向量尺寸的可解释性维度统计表

| 向量类型 | 维度范围 | 覆盖协议栈范围 | 白盒可读 (`whitebox`) | 灰盒频谱 (`greybox`) | 机器指纹 (`opaque`) | 可解释占比 (白盒) |
| --- | --- | --- | --- | --- | --- | --- |
| **`PVec` (`Vec64`)** | `[0..63]` (64d) | L7 核心 Payload + 流量语境层 | **44 维** (`[0..39]`, `[60..63]`) | **8 维** (`[40..47]`) | **12 维** (`[48..59]`) | **68.8%** |
| **`PVec2x`** | `[0..127]` (128d) | `PVec` + 扩展载荷/代码文章抑制 + HTTP WAF 交互层 | **100 维** (`+56`：`[64..87]`, `[88..119]`) | **8 维** (`+0`) | **20 维** (`+8`：`[120..127]`) | **78.1%** |
| **`PVec4x`** | `[0..255]` (256d) | `PVec2x` + L4/TLS/NDR 高频攻击源锁定 + 宽桶全息层 | **156 维** (`+56`：`[128..183]`) | **16 维** (`+8`：`[184..191]`) | **84 维** (`+64`：`[192..255]`) | **60.9%** |

---

## 2. 前置核心机制：分层独立定标、零截断分段扫描与 `minirehs/ragel` 单遍自动机

### 2.1 严格前缀恒等与分层独立定标（Tier-Local Scaling）
- **原始向量前缀恒等**：每个 64 维层块（`[0..63]`、`[64..127]`、`[128..191]`、`[192..255]`）只依赖所属协议层输入独立求值，绝不跨层除以全局模长。因此无论输入是 `16B` 短参数还是 `48KB` 多段文档，`p4x.To2x() == p2x`、`p2x.ToPVec() == pvec` 均满足**比特级恒等**。
- **正交零填充升级**：调用 `pvec.Upgrade2x()` 或 `p2x.Upgrade4x()` 时，高维协议块置 `0`，其存在掩码位 `has_http_ctx` (`d[88]`) 与 `has_transport_ctx` (`d[128]`) 自动为 `0`。
- **活跃子空间加权余弦（`WeightedActiveCosine`）**：在 `TierUnitInto` 中，每个 `64d` 块独立归一化为单位模长（全零未采集块保持全 `0`）。计算查询向量 $u_q$ 与原型 $u_p$ 的相似度时，若 $u_q$ 的某个高阶 `64d` 块能量为 `0`，自动将该块从分母范数中屏蔽，确保低维向量零填充送入高维模型时不会遭受 $1/\sqrt{K}$ 的模长稀释惩罚。

### 2.2 零拷贝语法感知分段器（`segmenter.go`）与三遍按需解码器（`canonical.go`）
1. **彻底废除 `1024B` 截断盲区（Zero-Copy Syntax-Aware Segmenter）**：
   - `SplitSegments` 在原始 `[]byte` 上单遍线性扫描字符串状态、括号栈与围栏边界（```` ``` ```` / `~~~` / `<code>...</code>` / `<pre>...</pre>`），按语义自然切点（围栏起止、Markdown 空行 `\n\n`、JSON/JS 顶层语句边界 `;` / `},`）将任意长度文档切分为 `~2KB–4KB` 的零拷贝 `SegmentSpan{Start, End, Kind}` 序列，并同步输出全长词法引号/括号配平度。
2. **三遍按需有界解码（`canonicalizeSegment`）**：若分段未触发编码转义（`%XX`、`\x`、`\u`、`&...;`、`/*`、`${` 或高置信 Base64 令牌）则**零拷贝跳过**；否则最多执行 3 遍有界规范化以剥离多重嵌套混淆：
   - 百分号编码 `%XX`、Query `+` 空格还原、JSON `\"` / `\/` 反转义与 IIS Unicode `%u00XX`；
   - 反斜杠十六进制/Unicode 转义 `\xXX`、`\u00XX`；
   - HTML 命名实体（`&lt;` `&gt;` `&quot;` `&apos;` `&amp;` `&colon;` `&sol;` `&lpar;` `&rpar;`）与十进制/十六进制数值实体（`&#60;`、`&#x3c;`）；
   - SQL 版本内联注释 `/*!50000UNION*/`（剥壳保留内部关键字，同时自动豁免 JS `/*! Copyright` 版权横幅）与普通 `/*...*/` 内联注释（折叠为空格并累计 `commentHits`）；
   - Log4j / EL 单字符查找混淆 `${lower:x}`、`${upper:x}`、`${::-x}`、`${env:FOO:-x}` 还原展开；
   - **双路高置信 Base64 内窥（`tryDecodeBase64Peek`）**：同时探测 `eyJ...` JWT Header 与最长连续 Base64 载荷，若解码后可打印 ASCII 占比 $\ge 72\%$ 或命中 Java 序列化魔数 `0xACED`，同步送入单遍算子自动机。

### 2.3 `minirehs/ragel` 编译态单遍算子链与跨段体裁聚合公式（`compiled_rules.go` / `document.go`）
1. **零 `countSubstrings` 循环、100% SIMD 预滤单遍自动机**：
   - 全部 44 条安全算子链与内联围栏门控通过 `github.com/yaklang/minirehs/ragel` Go 原生组合子编译为单一 `minirehs.Database`（C99 16-bucket Fat Teddy ARM NEON / SSSE3 SIMD 预滤 + Glushkov 位并行 `BackendMVS`，编译期强制断言 `NumAlwaysOn == 0`）。
   - 单遍扫描同时产出每条攻击链 $m$ 的**推进深度** $\text{ChainDepth}[m] = \max_k (\text{step}_k / K_m) \in [0, 1]$、**非围栏推进深度** $\text{UnfencedDepth}[m]$（仅统计 `ContextFlag == 0` 非围栏上下文命中）、12 类安全算子大类的频次 $\text{CatHits}[12]$ 以及**二级算子紧邻转移矩阵** $\text{Bigram}[12][12]$。
2. **四大易混体裁的跨段一致性与离群夹带定位公式（`AnalyzeDocument`）**：
   - **前端 `.min.js` 一致性**：设各非空段 JS 模块结构分均值为 $\mu_{\text{js}}$、标准差为 $\sigma_{\text{js}}$、命中覆盖率为 $C_{\text{js}}$，变异系数 $\text{CV} = \sigma_{\text{js}} / \mu_{\text{js}}$，则：
     $$\text{MinifiedJSCoherence} = \text{clamp}_{0,1}\!\big((0.60\,C_{\text{js}} + 0.62\,\mu_{\text{js}})\cdot \max(0.42,\; 1 - 0.28\,\text{CV})\big)$$
   - **工程源码一致性**：统计跨段模块声明与强语法边界覆盖率 $C_{\text{src}}$，$\text{SourceCodeCoherence} = \text{clamp}_{0,1}(0.46 + 0.72\,C_{\text{src}})$。
   - **技术文章围栏集中度与离群夹带对比度**：
     $$\text{FencedAttackRatio} = \frac{\sum_{i \in \text{Fence}} S_i}{\sum_{i=1}^{N} S_i}, \qquad \text{OutlierContrast} = \max_i S_i^{\text{eff}} - \text{median}_i(S_i^{\text{eff}})$$
     当长文档存在非围栏高危离群段（$S_{i^*}^{\text{eff}} \ge 0.48$ 且非一致 `.min.js`/源码）时，`AnalyzeDocument` 精确定位异常字节区间 `[ByteStart, ByteEnd)` 并直接以该异常焦点生成前缀恒等的 `PVec(64) ⊂ PVec2x(128)`；反之在 `SensitivityBalanced` 下对一致的 `.min.js`、多语言源码与围栏技术博客自动激活 `[76..79]` 抑制器实现 `< 0.5%` 超低误报。

---

## 3. Tier 1：`PVec [0..63]`（L7 核心 Payload 层）逐维详解

### 3.1 Group 1A `[0..7]`：形态与数据类型纯净度（`whitebox` 可解释）

| 索引 | 指标名 | 中文名 | 精确计算算法与抗绕过设计 |
| --- | --- | --- | --- |
| `0` | `numeric_purity` | 纯数字度 | 去首尾空白后：严格十进制整数给 `1.0`；合法带符号单小数点浮点数给 `0.90`；布尔字面量 `true/false` 给 `0.80`。**破戒断崖惩罚**：一旦混入任何非数字字符（如 `"10086'"`），上限骤降为 $\text{clamp}_{0,1}(0.42 \times N_{\text{digit}}/L)$（`"10086'"` 立刻跌至 `0.35`）。 |
| `1` | `alpha_ident_purity` | 纯字母/标识符度 | 全 ASCII 字母给 `1.0`；仅含 `[a-zA-Z0-9_-]` 的干净标识符给 `0.85`（若长度 $\ge 16$ 且数字过半则降为 `0.35` 让位给 Hash/UUID）；纯字母加空格短语给 `0.65`；混入特殊符号则降为 $0.35 \times N_{\text{alpha}}/L$。 |
| `2` | `hash_like` | Hash/UUID拟态 | 标准 36 位 `8-4-4-4-12` 十六进制 UUID 给 `1.0`；长度 $\ge 16$、全字符属于 `[0-9a-fA-F]` **且同时包含数字与字母**（避免纯数字串或纯英文单词误判）时，命中标准摘要长度 `{16,24,32,40,48,56,64,96,128}` 给 `0.98`，其余偶数长度给 `0.80`。 |
| `3` | `b64_jwt_like` | Base64/JWT拟态 | 以 `eyJ` 开头且由两个 `.` 分隔合法 Base64URL 字符的三段式 JWT 给 `1.0`；长度 $\ge 12$、全字符落在 Base64 表且兼具大写+小写+(数字或 `=` 填充)时，基础分 `0.72` + 4字节对齐 `+0.18` + 尾部 `=` `+0.10`。 |
| `4` | `structured_data_like` | 结构化KV/JSON度 | 首尾为 `{...}` 或 `[...]` 且含 `:`/`,`/`"` 给 `0.95`；首尾为 `<...>` 且含闭合标签 `</` 给 `0.85`；含 $\ge 2$ 个 `=` 与 $\ge 1$ 个 `&` 且不含空白引号尖括号的标准 Query 串给 `0.85`。 |
| `5` | `uri_path_like` | URL/文件路径度 | 以 `http(s)://`、`ws(s)://`、`ftp://`、`file://` 开头且无空格给 `0.96`；以 `/`、`./`、`../` 开头无空格且不含 `<>` 给 `0.88`；含 $\ge 2$ 个 `/` 或 `\` 且无空白给 `0.72 / 0.68`。 |
| `6` | `natural_text_like` | 自然语言度 | 合法 UTF-8 前提下：含 $\ge 6$ 个多字节 UTF-8 字节（如中文）且特殊符号率 $< 15\%$ 时给 $0.65 + 0.35 \times R_{\text{high}}$；英文多词（空格 $\ge 1$、字母 $\ge 50\%$、符号率 $< 12\%$）且元音占字母比落在自然区间 `[0.22, 0.58]` 时给 $\text{clamp}_{0,1}(0.60 + 2.0 \times R_{\text{space}})$。 |
| `7` | `binary_ctrl_ratio` | 二进制/控制符率 | 统计 `< 0x20`（不含 `\t\r\n`）与 `0x7f` 控制字节占比；若非合法 UTF-8 则累加 `>= 0x80` 原始高字节占比，乘 `2.5` 放大截断至 `[0, 1]`（抓二进制魔数与 Shellcode）。 |

### 3.2 Group 1B `[8..15]`：规模、信息熵与符号丰度（`whitebox` 可解释）

| 索引 | 指标名 | 中文名 | 精确计算公式与算法 |
| --- | --- | --- | --- |
| `8` | `payload_len_log` | Payload长度对数 | $\min(\ln(1 + L_{\text{orig}}) / \ln(4097), 1.0)$，对短参数变化敏感且长报文平滑饱和。 |
| `9` | `shannon_entropy` | 全局信息熵 | 统计 256 字节频次表 $c_b$，$H = -\sum (c_b/L)\log_2(c_b/L)$，输出 $H / 8.0 \in [0, 1]$。 |
| `10` | `entropy_local_jump` | 局部熵突变 | 以 `24` 字节窗口滑动计算局部熵，取 $(H_{\max} - H_{\min}) / 5.0$，识别“干净前缀 + 高熵编码载荷”。 |
| `11` | `symbol_richness` | 符号丰度 | 统计去重后的特殊标点/运算符种类数 $U_{\text{sym}}$，输出 $\min(U_{\text{sym}} / \min(L, 20), 1.0)$。 |
| `12` | `symbol_density` | 特殊符号密度 | 特殊符号总出现次数除以扫描长度 $N_{\text{sym}} / L$。 |
| `13` | `case_flip_rate` | 大小写翻转率 | 相邻连续英文字母对中发生大小写切换的比例乘 `1.6`（抓 `sElEcT` 大小写绕过）。 |
| `14` | `repeat_run_ratio` | 重复游程比 | $\max(\text{相邻同字节率}, 0.75 \times \text{步长 2/3 周期重复率})$，同时捕捉缓冲区溢出长串 `AAAA...` 与目录回溯 `../../../../`。 |
| `15` | `token_switch_rate` | 词元切换密度 | 将字节映射为 6 类语法角色，统计相邻字节角色切换率乘 `1.4`，衡量表达式语法树复杂度。 |

### 3.3 Group 1C `[16..23]`：编码嵌套与语法结构失衡（`whitebox` 可解释）

| 索引 | 指标名 | 中文名 | 精确计算公式与算法 |
| --- | --- | --- | --- |
| `16` | `url_encode_density` | URL编码密度 | 首遍扫描识别出的合法 `%XX` 字节数占总长比例乘 `1.5`。 |
| `17` | `nested_encode_depth` | 嵌套编码深度 | 解码层数 $\times 0.45$ + Hex/Unicode/Lookup转义(`+0.30`) + HTML实体(`+0.25`) + 非JWT内嵌Base64(`+0.25`)。 |
| `18` | `quote_imbalance` | 引号密度与失衡 | 单/双/反引号密度 $\times 3.0$；对超 `1KB` 长报文（如前端 `.min.js` Bundle、大型 JSON 或长文章）采用最长 `32KB` 字符串状态感知词法器 `checkFullLexicalImbalance` 校验真实配平性，杜绝 `1024B` 窗口截断伪失衡；若任一引号真实未闭合且非英文缩写撇号，直接阶跃 `+0.58`。 |
| `19` | `bracket_nesting` | 括号嵌套与失衡 | 栈追踪 `()` `[]` `{}` 的最大嵌套深度 $D_{\max} \times 0.18 + \text{未配平残差} \times 0.28$。 |
| `20` | `comment_null_signal` | 注释与截断信号 | 内联注释命中数 $\times 0.40$ + 空字节数 $\times 0.70$ + 行尾 `--` / `--+` / `#` 截断 `+0.55`（排除 Markdown 标题与纯 URL 锚点）。 |
| `21` | `weird_whitespace` | 异常空白绕过 | 非常规空白（`\t\r\n\v\f` + 内联 `/**/`）占总空白比例；若命中 CRLF 响应头注入（`%0d%0a` + `Set-Cookie:/Location:` 等）直接拉升至 `0.98`。 |
| `22` | `escape_density` | 转义反斜杠密度 | `\` 与 `\x/\u` 转义计数除以 $\max(L, 6) \times 4.0$。 |
| `23` | `head_tail_diverge` | 首尾形态异构度 | 前半段与后半段在 6 类语法角色频率分布上的 $L_1$ 距离乘 `0.5`（抓 `normal_val + exploit_tail`）。 |

### 3.4 Group 1D `[24..39]`：安全攻击原语探针（`whitebox` 可解释）

在三遍解码归一化视图 `norm` 与 Base64 内窥视图 `b64Peek` 上同步取最大值，采用 256 位字节存在性掩码加速 + 词边界检查 `containsWord` + 自然散文语境阻尼 `proseLike`：

- `24 prim_sql_dml`：`select/union/insert/update/delete/drop/from/where/having/group/order` 词边界共现度（纯自然散文无 SQL 标点时阻尼压至 `0.14`，含 `union [all] select` 直加 `+0.48`）。
- `25 prim_sql_func`：`sleep(`/ `benchmark(` / `waitfor delay` / `pg_sleep` / `extractvalue(` / `updatexml(` / `information_schema` / `@@version` / `load_file(` / `into outfile` 命中计分。
- `26 prim_tautology`：`or/and/||/&&` 与 `1=1` / `'='` / `'a'='a` / `1=2` / `like '%` 或 `' or ` 闭合永真结构。
- `27 prim_xss_tag_dom`：`<script` / `<svg` / `<img` / `<iframe` / `<math` 等标签及 `document.cookie` / `innerhtml` / `alert(` 等汇点。
- `28 prim_xss_event_proto`：`onerror=` / `onload=` / `onfocus=` / `ontoggle=` 等事件属性与 `javascript:` / `vbscript:` / `data:text/html` 伪协议。
- `29 prim_cmd_shell_meta`：`$(` / `${ifs}` / 成对反引号 / `&&` / `||` / `; ` / `| ` 命令连接元结构。
- `30 prim_cmd_bin_os`：`/bin/sh` / `cmd.exe` / `-enc ` 或敏感命令词根（`bash/powershell/whoami/curl/wget/nc/chmod/certutil` 等）与管道分隔符共现。
- `31 prim_path_traversal`：归一化后 `../`、`..\`、`..;` 出现次数 $\times 0.45$。
- `32 prim_sensitive_path`：`/etc/passwd`、`/etc/shadow`、`/proc/self`、`win.ini`、`web.xml`、`.env`、`.git/config`、`id_rsa`、`wp-config.php` 等高敏文件锚点。
- `33 prim_ssrf_net_scheme`：`169.254.169.254` / `100.100.100.200` / 回环与进制变形 IP / RFC1918 私网 URI / `gopher/dict/file/ldap/rmi/iiop/tftp/jar` 协议，兼顾开放重定向权威欺骗（`0.42`）。
- `34 prim_template_expr`：`{{` / `}}` / `${` / `#{` / `<%=` / `${jndi:` / `__class__` / `__mro__` / `__globals__` / `java.lang.runtime` / `processbuilder`。
- `35 prim_deser_magic`：`rO0AB` / `\xac\xed\x00\x05` / `"@type"` / PHP `O:N:"` / `__wakeup` / `commons.collections` / Python Pickle `cos\nsystem` / `__reduce__`。
- `36 prim_xxe_entity`：`<!doctype` / `<!entity` / `system "` / `public "` / `php://filter` / `php://input` / `expect://` / `phar://`。
- `37 prim_nosql_ldap`：`$ne` / `$gt` / `$lt` / `$gte` / `$where` / `$regex` / `$nin` / GraphQL `__schema` / LDAP `*)(` 注入符。
- `38 prim_webshell_code`：`eval(` / `assert(` / `base64_decode(` / `gzinflate(` / `$_post[` / `$_request[` / `passthru(` / `shell_exec(` / `frombase64string`。
- `39 prim_prompt_inj`：中英文指令覆盖（`ignore previous instructions`、`developer mode`、`<|im_start|>`、`[inst]`、`忽略之前`、`系统提示词`、`越狱模式`）。

### 3.5 Group 1E `[40..47]`（`greybox` 半可解释）、Group 1F `[48..59]`（`opaque` 不可解释）与 Group 1G `[60..63]`（`whitebox` 流量语境与编码逃逸）

- **`[40..47] syntax_rhythm_0..7`（灰盒）**：定义 6 种字节语法角色 `0=Alpha, 1=Digit, 2=Quote, 3=Bracket, 4=Op, 5=Space`，统计相邻字节二阶马尔可夫频数矩阵 $T \in \mathbb{N}^{36}$ 并除以 $L-1$，再用确定性正交符号核 $S_{k,t} \in \{-1, +1\}$ 压缩为 8 维分量。
- **`[48..59] ngram_sketch_0..11`（不可直读机器指纹）**：在归一化字节流上提取滑动 `3-gram`（权重 `1.0`）与 `4-gram`（权重 `0.75`），经 64 位 SplitMix 终结器映射至桶 $b = h \bmod 12$ 与正负号 $s \in \{-1, +1\}$ 累加并做块内 L2 单位归一化（若存在 Base64 内窥则按 `0.6` 权重叠加后再归一化）。在监督神经网络（V3 Cross+ResSiLU）中自动置零，专供原型聚类与未知 0-day 增量学习。
- **Group 1G `[60..63]`（白盒可解释，从原 Tier-1 哈希桶回收升级）**：

| 索引 | 指标名 | 中文名 | 精确算法说明 |
| --- | --- | --- | --- |
| `60` | `traffic_crawler_bot` | 合规爬虫/robots.txt特征 | 识别主流搜索引擎/AI 爬虫/探活 UA（`Googlebot`、`Bingbot`、`GPTBot`、`ClaudeBot`、`Applebot`、`UptimeRobot` 等）以及 `robots.txt`、`sitemap.xml`、`ads.txt`、`/.well-known/security.txt`、`llms.txt`、`favicon.ico` 标准发现载荷；**严格抗夹带门控**：一旦检测到任意攻击原语（如 `Googlebot + ' OR 1=1--`）立即清零 `0.0`，杜绝伪造 UA 绕过。 |
| `61` | `traffic_recon_scanner` | 扫描器/敏感端点探测 | 识别自动化扫描器指纹（`sqlmap`、`nuclei`、`nikto`、`ffuf`、`dirsearch`、`gobuster`、`xray`、`acunetix`、`nessus`、`masscan` 等）及后台管理/调试/备份资产测绘端点（`/actuator/env`、`/swagger-ui`、`/phpmyadmin`、`/wp-login.php`、`/.git/HEAD`、`backup.sql`、`phpinfo.php` 等，映射 `CWE-200` / `T1595`）。 |
| `62` | `suppress_config_sys` | 系统配置/OpenAPI抑制 | 专门抑制无威胁 `systemd` 单元文件（`[Unit]`/`[Service]`/`ExecStart=`）、Nginx/HAProxy/YAML/TOML/INI/结构化日志及合规 OpenAPI 相对引用（`"$ref": "#/components/schemas/..."`），消除配置与规范文本误报。 |
| `63` | `evasion_unicode_split` | Unicode/全宽/超长编码绕过 | 专职捕获 IIS 全宽编码（`%uff0e`、`%u2215`、`%u2216`、`%uff1c`）、3/4 字节超长 UTF-8（`%c0%ae`、`%e0%80%ae`、`%f0%80%80%af`）、畸形 IIS 字节（`%c0%qf`、`%c1%pc`、`%bg%qf`）与十六进制字面量路径混淆（`0x2e0x2e0x2f`）。 |

---

## 4. Tier 2：`PVec2x [64..127]`（扩展 Payload 精判 + 代码/文章抑制 + HTTP WAF 交互层）逐维详解

> **维度理性化与白盒升级说明**：针对实时 WAF + NDR 生产场景，除了早期将 `[84..87]` 升级为四个解耦白盒细分原语（`sub_open_redirect`、`sub_crlf_header_split`、`sub_auth_jwt_tamper`、`sub_url_authority_risk`）外，v0.2.5 进一步从 Tier-1 哈希桶回收 `[60..63]` 升级为四个白盒流量语境与编码绕过维度（`traffic_crawler_bot`、`traffic_recon_scanner`、`suppress_config_sys`、`evasion_unicode_split`），使 `PVec(64d)` 白盒率提升至 **`68.8%`（44/64）**、`PVec2x(128d)` 白盒可解释率跃升至 **`78.1%`（100/128）**，同时保持 `PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256)` 100% 比特级前缀恒等。

### 4.1 Sub-block 2A `[64..87]`：细分漏洞子原语与代码/JS/文章硬负例抑制器（24 维 `whitebox` 可解释）

| 索引 | 指标名 | 中文名 | 精确算法说明 |
| --- | --- | --- | --- |
| `64` | `sub_sqli_union_stack` | SQL联合/堆叠子原语 | 精确匹配 `union [all] select` 或 `; drop/insert/update/delete/exec` 堆叠语法。 |
| `65` | `sub_sqli_time_error` | SQL时间/报错子原语 | 细分延时函数（`sleep/pg_sleep/waitfor/benchmark`）与报错提取函数（`extractvalue/updatexml/gtid_subset`）。 |
| `66` | `sub_xss_breakout` | XSS属性/标签逃逸 | 专职检测 `"><`、`'><`、`" on`、`</script>` 等 HTML/属性上下文闭合逃逸序列（不再混用 OpenRedirect/CRLF/JWT）。 |
| `67` | `sub_xss_dom_sink` | XSS脚本执行汇点 | 聚焦 `document.cookie/domain`、`window.location`、`eval/atob/fetch/fromcharcode` 执行与外带汇点（独立配平 `.min.js` Bundle 自动阻尼）。 |
| `68` | `sub_deser_java_json` | Java/JSON反序列化细分 | 聚焦 Java `rO0AB`/`0xACED` 与 Fastjson/Jackson/Spring/XStream 类加载链。 |
| `69` | `sub_deser_php_py` | PHP/Pickle反序列化细分 | 聚焦 PHP `O:N:"`/`__wakeup` 与 Python Pickle `gASV`/`__reduce__`/`cos\nsystem`。 |
| `70` | `sub_cmdi_unix` | Unix命令注入细分 | 聚焦 `/bin/sh`、`${ifs}`、`$(`、`curl/wget`、`nc -e`、`/etc/passwd` Unix 利用链。 |
| `71` | `sub_cmdi_win_ps` | Win/PS命令注入细分 | 聚焦 `cmd.exe`、`cmd /c`、`powershell -enc`、`certutil`、`%comspec%` Windows 利用链。 |
| `72` | `sub_jndi_lookup` | JNDI远程查找专有原语 | 展开后命中 `${jndi:` 或 `jndi:(ldap|rmi|dns|ldaps|iiop|corba|nis)` 给 `0.98`，专门剥离 JNDI 与普通 SSTI。 |
| `73` | `sub_ssti_engine` | SSTI模板反射链细分 | 检测 `{{` 模板定界（严禁单独计裸 `}}` 以免误伤嵌套 JSON）与反射对象链（`__mro__`/`.popen(`/ `lipsum` / `cycler` / `<#assign` / `<%=`）。 |
| `74` | `evasion_packer_obfusc` | 恶意Packer/无字母混淆 | 专门捕捉 JSFuck/AAEncode（`(![]+[])`、`$=~[];`）、Dean Edwards 恶意加密壳 `eval(function(p,a,c,k...)`、密集 `\xXX` Shellcode、PHP 无字母异或/取反 WebShell（`$_=` + `^/~`）及 PowerShell `[char]` 拼接混淆。 |
| `75` | `format_proto_anomaly` | 原型链污染/格式化串 | 检测 `__proto__`、`constructor.prototype`、`constructor[prototype]` 原型链污染（`CWE-1321`）以及 `%n%n`/`%x%x%x`/`%08x.` 格式化字符串内存读写原语（`CWE-134`）。 |
| `76` | `suppress_prose` | 自然语句/长文抑制器 | 合法 UTF-8、无高危逃逸原语与未闭合引号，且满足（空格 $\ge 4$ + 英文功能词 $\ge 2$）或高自然中文度时置 `0.94`，抑制含 `select/update/union/script` 的自然语言误报。 |
| `77` | `suppress_minified_js` | JS压缩混淆代码抑制器 | **前端 `.min.js` 与商业 `_0x` 混淆降误报核心**：要求全长引号/括号词法严格配平、非 HTML `<` 标签逃逸且无恶意 Packer，命中 UMD/Webpack/Vite/ESM 语法块（`!function(`/ `"use strict"` / `__webpack_require__` / `Object.defineProperty` / 密集 `:1,:!0` 映射表）或配平 `_0x` 字符串旋转模块时置 `0.75~1.00`。 |
| `78` | `suppress_source_code` | 多语言工程源码抑制器 | 全长词法配平且无注入逃逸时，识别 Go/Python/Java/TS/Rust/C/CSS 工程源码特征（`package`/`func`/`err != nil`/`def`/`public class`/`export function`/`#include`/`diff --git`）及无永真式的干净 `CREATE/ALTER TABLE` SQL DDL，置 `0.72~1.00`。 |
| `79` | `suppress_article_html` | 富文本/技术文章抑制器 | 识别含标题/列表/链接/围栏的多段中英文 Markdown 技术教程，以及**零 `<script>/<svg>/<iframe>`、零 `on*=` 事件与 `javascript:`** 的干净 CMS 富文本排版 HTML（`<article>/<p>/<div>/<h1>..<h3>/<ul>/<table>`），置 `0.75~1.00`。 |
| `80` | `suppress_safe_uri` | 合规URL/路由/邮箱抑制 | 无内网 SSRF/目录穿越/引号尖括号/十六进制 IP/权威 `@` 欺骗的标准公网 URL、REST 路由或合规邮箱/ISO 时间戳给 `0.92~0.95`。 |
| `81` | `suppress_clean_struct` | 合规结构化数据抑制器 | 经抗夹带语法校验的纯正则表达式与 WAF/Suricata/SecRule/YARA 防御规则文本（`0.98`，映射到无 CWE 的 `BenignRegexRule`）、带有效非空签名且非 `alg:none` 的标准 JWT（`0.95`）、配平干净 JSON/GraphQL/URL-KV（`0.90`）以及无威胁多行配置文件/结构化日志/运维状态文本块（`0.74`，配合 `suppress_prose=0.64` 映射到无 CWE 的 `BenignConfigLog`）。 |
| `82` | `multi_prim_confirm` | 多原语交叉确认锚 | 当 `[76..81]` 抑制器均未激活（$<0.35$）且攻击原语与逃逸结构共现时，输出 $\sqrt{P_{\text{atk}} \cdot \max(B_{\text{breakout}}, 0.45)} \cdot (1 - S_{\max})$ 作为高置信 WAF 阻断确认信号。 |
| `83` | `short_probe_risk` | 短载荷高危探针分 | 专门强化 $\le 20\text{B}$ 极短高危探针（如 `\|id\|`、`%0aid`、`${7*7}`、`@(1+2)`、`1' or 1=1`），置 `0.90~0.92`。 |
| `84` | `sub_open_redirect` | 开放重定向欺骗原语 | 专职检测协议相对 `//evil.com`、反斜杠 `\/evil.com`、参数重定向 `redirect=https://` 与权威 `trusted.com@evil.com` 欺骗（`CWE-601`），与 SSRF 和 XSS 几何正交。 |
| `85` | `sub_crlf_header_split` | CRLF响应头拆分原语 | 专职检测 `%0d%0a` / `\r\n` 与 `Set-Cookie:`/`Location:`/`Transfer-Encoding:` 等 HTTP 响应头拆分攻击（`CWE-113`）。 |
| `86` | `sub_auth_jwt_tamper` | 认证/JWT篡改原语 | 专职检测 JWT `alg:none`、`jku`/`x5u`/`kid` 篡改与无签名尾点令牌（`CWE-287`）。 |
| `87` | `sub_url_authority_risk` | URL主机/权威高危度 | 独立刻画 URL 目标主机/权威本身的风险层级：云 IMDS（`169.254.169.254`/`100.100.100.200`/`metadata.google.internal`）、进制/IPv6/圈字符混淆 IP、K8s 内网与 OOB 外带域置 `0.95+`；常规 `localhost`/RFC1918 私网置 `0.78`；普通公网完整 URL 严格为 `0.00`。 |

### 4.2 Sub-block 2B `[88..127]`：HTTP 协议与 WAF 交互层（32 白盒 + 8 骨架指纹）

| 索引 | 指标名 | 中文名 | 精确算法说明 |
| --- | --- | --- | --- |
| `88` | `has_http_ctx` | 存在HTTP上下文 | 掩码位：`1.0` 表示携带 HTTP 请求或响应上下文；纯裸 Payload 为 `0.0`。 |
| `89` | `has_resp_ctx` | 存在HTTP响应 | 掩码位：`1.0` 表示已关联配对 HTTP 响应报文。 |
| `90` | `param_loc_code` | 参数所属位置编码 | `0.0`=整包 Max-Margin 聚合视图，`0.2`=Path，`0.4`=Query，`0.6`=Body，`0.8`=Header，`1.0`=Cookie。 |
| `91` | `http_method_risk` | HTTP方法写风险 | `GET/HEAD/OPTIONS=0.15`，`POST=0.65`，`PUT/PATCH=0.80`，`DELETE=0.92`，其他自定义方法 `1.0`。 |
| `92` | `http_path_depth` | URL目录深度 | $\min(\text{depth}/8.0, 1.0)$。 |
| `93` | `http_path_dyn_ratio` | 动态路径段占比 | 归一化路由中 `{int}/{uuid}/{hex}/{suspect}` 动态参数段占总段数的比例。 |
| `94` | `http_is_static_ext` | 静态资源后缀 | 命中 `.js/.css/.png/.jpg/.svg/.ico/.woff2/.map/.webp` 置 `1.0`。 |
| `95` | `http_is_auth_login` | 认证登录路由与载荷 | 路由命中 `/login,/signin,/oauth,/sso,/auth/,/token`（`0.95`）或参数键含 `password/passwd/grant_type/otp`（`0.92`）。 |
| `96` | `http_is_admin` | 管理/动态脚本端点 | 路由命中 `/admin,/manage,/console,/internal,/system,/settings,/role,.php,.jsp,/cgi-bin`（若已归属登录/导出/探测则自动退居次位 `0.25~0.35`）。 |
| `97` | `http_is_bulk_export` | 批量导出/备份路由 | 路由命中 `/export,/backup,/dump,.sql,.csv,.tar.gz,.bak`（`0.95`）或参数 `limit >= 1000`（`0.88`）。 |
| `98` | `http_is_upload` | 文件上传请求特征 | `Content-Type` 为 `multipart/form-data` 或 `octet-stream`（`0.95~1.0`），或 `POST/PUT` 上传路由（`0.85`）。 |
| `99` | `http_is_webhook_rpc` | Webhook/RPC/MCP特征 | 命中 `/webhook,/callback,/notify,/rpc,/graphql,/mcp`、回调签名头 `X-Signature` 或 Body 含 `"jsonrpc"`（`0.90~1.0`）。 |
| `100` | `http_debug_probe` | 敏感元数据探测 | 命中 `/.env,/.git,/actuator,/swagger,/openapi,/api-docs,/debug,/phpinfo,/server-status,/.well-known,/pprof,/heapdump` 置 `0.95`。 |
| `101` | `http_browser_ua` | 标准浏览器UA度 | `Mozilla/5.0` 内核（`0.55`）+ `Accept-Language`（`+0.25`）+ `Sec-Fetch-*` 或丰富头数（`+0.20`）。 |
| `102` | `http_scanner_ua` | 扫描器/Agent指纹 | 漏洞扫描器（`sqlmap/nuclei/nikto/ffuf/xray/burp`）置 `1.00`；编程 SDK 与 AI Agent（`curl/python-httpx/go-http/claude/gpt/mcp`）置 `0.76`；空 UA 置 `0.70`。 |
| `103` | `http_has_auth` | 携带鉴权凭据 | 携带 `Authorization/X-API-Key` 置 `1.0`，仅携带 `Cookie` 置 `0.8`。 |
| `104` | `http_max_param_atk` | 同包最大攻击原语 | 当前请求所有提取参数在 `[24..39]` 攻击原语上的最大值。 |
| `105` | `http_anom_param_rat` | 同包异常参数占比 | 偏离干净数字/标识符/Hash 且携带攻击原语或高符号密度的参数占比。 |
| `106` | `http_status_2xx_3xx` | 2xx/3xx成功重定向 | 状态码 `2xx` 置 `1.0`，`3xx` 重定向置 `0.5`。 |
| `107` | `http_status_401_403` | 401/403鉴权拦截 | 状态码 `401/403` 置 `1.0`，携带 `WWW-Authenticate` 或跳转登录挑战置 `0.75~0.85`。 |
| `108` | `http_status_404` | 404不存在状态 | 状态码 `404` 置 `1.0`，其余 `4xx` 预期客户端业务错误（如 `400/422`）置 `0.80`。 |
| `109` | `http_status_5xx` | 5xx服务端错误 | 状态码 `500..599` 置 `1.0`。 |
| `110` | `http_resp_is_json` | JSON结构响应 | 响应体或 `Content-Type` 为非 HTML 的结构化 JSON API 报文置 `1.0`。 |
| `111` | `http_resp_is_html` | HTML文档响应 | 响应体含 `<!DOCTYPE html>/<html/<body` 或 `text/html` 置 `1.0`。 |
| `112` | `http_resp_amp_dump` | 响应膨胀与批量导出 | 综合响应体积对数、Req→Resp 放大比、`Content-Disposition: attachment`（`0.92`）以及 `INSERT INTO`/多行 CSV 批量转储结构（`0.88~0.92`）。 |
| `113` | `http_leak_stack_sql` | 堆栈/SQL报错泄露 | 扫描 SQL 语法报错（`SQL syntax/ORA-0/SQLSTATE[`）与语言异常堆栈（`Traceback/Exception in thread/panic:`，`CWE-209`）。 |
| `114` | `http_leak_secret` | 密钥/.env配置泄露 | 扫描 PEM 私钥头、云 `AKIA`/`aws_secret_access_key`、`db_password=`、`jwt_secret`（`CWE-200`）。 |
| `115` | `http_leak_dir_list` | 目录遍历列表暴露 | 扫描 `Index of /`、`Parent Directory</a>`、`Directory listing for /`（`CWE-548`）。 |
| `116` | `http_echo_cmd` | 系统命令回显信号 | 扫描 `uid=`/`gid=`、`root:x:0:0:`、多行 `/etc/passwd` 冒号记录及 `Windows IP Configuration`。 |
| `117` | `http_coupling` | 攻防因果得手耦合 | $\sqrt{\text{reqAtk} \times \text{respBad}}$，量化“入向载荷/探测/导出请求”与“出向回显/报错/泄密/批量转储”的因果得手闭环。 |
| `118` | `http_waf_bypass_hdr` | WAF绕过与伪造走私头 | 检测 `X-Original-URL`/`X-Rewrite-URL` 路径覆盖绕过（`+0.65`）、`X-Forwarded-For`/`X-Real-IP: 127.0.0.1/localhost` 本地信任伪造（`+0.55`）、同时携带 `Content-Length` 与 `Transfer-Encoding` 或重复 `CL` 走私（`+0.85`）以及畸形 `Content-Type` 绕过。 |
| `119` | `http_webshell_interact` | 加密WebShell通信拟态 | 非浏览器客户端对动态脚本端点（`.php/.jsp/.jspx/.asp/.aspx/.ashx`）发起高信息熵或高 Base64 浓度的 `POST` 请求并获得非 HTML 紧凑 `200 OK` 响应时置 `0.92`（直指冰蝎 Behinder / 哥斯拉 Godzilla 加密流量）。 |

- **`[120..127] http_schema_sketch_0..7`（`opaque` 不可直读）**：对 `M:<Method>`、`P:<PathTemplate>`、`H:<ReqHeader>`、`JK:<ReqJSONKey>`、`S:<StatusClass>`、`RK:<RespJSONKey>` 做 8 桶带符号哈希投影，支撑未知业务 API 自动聚类。

---

## 5. Tier 3：`PVec4x [128..255]`（传输 / TLS / 时序 / 底层协议 + 宽桶全息层）逐维详解

### 5.1 Sub-block 3A `[128..183]`：56 维传输、底层协议与实时 NDR 高频攻击源锁定指标（`whitebox` 可解释）

- **L4 包几何与分片绕过 `[128..139]`**：
  - `128 has_transport_ctx`（`WireInput` 掩码）、`129 wire_is_udp`、`130 wire_pkt_count_log`、`131 wire_bytes_up_log`、`132 wire_bytes_down_log`、`133 wire_dir_asymmetry`（$|U-D|/(U+D)$）、`134 wire_pkt_size_mean`（均值 `/1500`）、`135 wire_pkt_size_std`（标准差 `/750`）、`136 wire_tiny_frag_ratio`（非空包中 `<16B` 微小分片占比，抓 TCP 分段绕过 WAF）、`137 wire_chunk_split`（检测 `Transfer-Encoding: chunked` 配合 `\r\n1\r\n` 逐字节微 Chunk 拆分绕过）、`138 wire_mtu_full_ratio`（`>=1350B` 大包占比）、`139 wire_zero_payload_rat`。
- **TCP 状态与慢速耗尽 `[140..147]`**：
  - `140 tcp_syn_ratio`、`141 tcp_rst_fin_anomaly`（RST 扫描反弹或 SYN+FIN 畸形标志）、`142 tcp_psh_density`、`143 tcp_retrans_ratio`（重传/序列重叠逃逸）、`144 tcp_tiny_window`（接收窗口 `<256B` Sockstress/慢读特征）、`145 slowloris_score`（持续 $\ge 8\text{s}$ + 吞吐 $<40\text{ B/s}$ + 未闭合请求头组合评分）、`146 conn_duration_log`、`147 low_bps_anomaly`。
- **TLS 握手与 SNI / DGA 域名分析 `[148..157]`**：
  - `148 tls_present`、`149 tls_legacy_ver`（`< TLS 1.2`）、`150 tls_weak_cipher`、`151 tls_browser_ja`（含 GREASE、扩展数 $\ge 8$ 且 ALPN 为 `h2`/`http/1.1`）、`152 tls_auto_tool_ja`（无 GREASE 且扩展精简的自动化客户端）、`153 tls_sni_missing_ip`（无 SNI、裸 IP SNI 或 `SNI != HTTP Host` 域前置）、`154 tls_sni_entropy`、`155 tls_sni_dga_like`（主标签长度 $\ge 12$、连续辅音串 $\ge 4$、字母数字混杂与高字符熵综合 DGA 评分）、`156 tls_cert_self_anom`、`157 tls_non_http_alpn`。
- **会话时序、C2 心跳与 AI 黑客节奏 `[158..166]`**：
  - `158 iat_mean_log`、`159 iat_regularity`（对均值 $\ge 500\text{ms}$ 的序列计算变异系数 $\text{CV} = \sigma/\mu$，输出 $\text{clamp}_{0,1}(1 - 2.5\text{CV})$ 抓固定周期心跳）、`160 iat_jitter_beacon`（针对 $5\% \sim 20\%$ 受控随机抖动 C2 Beacon 的峰值响应 $1 - 3.5|\text{CV}-0.10|$）、`161 sess_burst_rate`、`162 sess_4xx_ratio`、`163 sess_path_diversity`、`164 sess_auth_fail_streak`、`165 ai_agent_think_cadence`（零静态资源请求 + 请求间隔落在 `0.75s~7.5s` LLM 推理生成耗时带的占比）、`166 ai_agent_clue_follow`（紧随前序响应隐藏线索路径发起访问）。
- **DNS 隧道与非 HTTP 原生二进制协议 `[167..175]`**：
  - `167 dns_tunnel_like`（子域名有效载荷长度 $\ge 24/48$ + 字符熵 $\ge 3.6$ + `TXT/NULL/CNAME` 记录 + 大响应负载）、`168 proto_ssh_banner`（`SSH-2.0-`）、`169 proto_mysql_wire`（MySQL 握手/认证协议头）、`170 proto_redis_resp`（Redis `*N\r\n$M\r\n` 与 `CONFIG SET/SLAVEOF`）、`171 proto_smb_rdp_ldap`（`\xffSMB`/`\xfeSMB`/RDP TPKT/LDAP BER）、`172 proto_jrmp_jdwp`（Java `JRMI`、`JDWP-Handshake`、Dubbo `0xdabb`）、`173 proto_socks_tunnel`（SOCKS4/5 或 `CONNECT` 隧道）、`174 wire_raw_entropy`（明文端口高熵未知加密流）、`175 proto_port_mismatch`（协议魔数与标准目标端口冲突，如 `8080` 端口跑 `JRMI`）。
- **实时 WAF + NDR 高频攻击源归因锁定 `[176..183]`（找出“谁在攻击”，保护高并发正常 SPA 浏览器与微服务）**：
  - `176 sess_qps_log`：单源会话每秒请求速率对数 $\min(\ln(1 + \text{RPS}) / \ln(501), 1.0)$。
  - `177 sess_param_fuzz_rate`：单源对同一路由高频变异参数值（SQLMap / `ffuf` / Burp Intruder）的 Fuzz 爆破强度（区别于参数结构恒定的高并发内部微服务）。
  - `178 sess_multi_vector_atk`：同一源会话在滑动时间窗内跨多种不同 CWE 攻击家族探测的密度 $\min(N_{\text{distinct\_cwe}} / 3.0, 1.0)$。
  - `179 sess_error_storm`：**高频错误风暴指数** $\text{clamp}_{0,1}((\text{RPS}/15.0) \times (R_{4\text{xx}} + 1.5 R_{5\text{xx}}))$——精准区分 `50+ RPS` 全 `200 OK` 的正常 SPA 前端 `.min.js`/静态资源并发加载（得分为 `0`）与产生大量 `403/404/500` 的扫描爆破流量！
  - `180 sess_ua_ja_mismatch`：HTTP `User-Agent` 声称为主流浏览器（Chrome/Safari/Firefox），但 TLS 握手呈无 GREASE 自动化工具指纹（`tls_auto_tool_ja >= 0.70`）或长会话零静态资源加载的伪装攻击者特征（置 `0.95`）。
  - `181 sess_post_mutation_rat`：单源会话中高频 `POST/PUT/DELETE` 状态变更写请求占比。
  - `182 sess_egress_exfil`：NDR 持续满 MTU 高熵流量外带或加密 WebShell 驻留控制通道评分。
  - `183 attacker_composite_score`：融合 L7 载荷确认、WAF 绕过头、高频参数 Fuzz、多向量交叉、错误风暴及底层隧道信标的实时攻击源锁定置信度 `[0.0, 1.0]`，直接驱动 `FlowAnalysisReport.Attacker` 输出攻击者角色与阻断依据。

### 5.2 `[184..191]`（`greybox` 半可解释）与 `[192..255]`（`opaque` 不可解释）

- **`[184..191] pkt_iat_rhythm_0..7`（灰盒）**：将每个数据包按 `方向(2) × 载荷尺度分桶(<16B / 16..255B / >=256B)` 编码为 6 种状态，计算二阶状态转移频率并正交投影为 8 维包序列节奏谱。
- **`[192..255] wide_sketch_0..63`（不可直读机器全息指纹）**：在载荷、流前缀与域名种子上同时提取 **字节 `2-gram`（权重 `0.6`）、`3-gram`（权重 `1.0`）、`1-skip bigram` 跳字二元组 `b[i]_b[i+2]`（权重 `0.7`，专门抵抗插入混淆）以及 `5-gram`（权重 `0.85`）**，通过 SplitMix64 投射至 64 桶并做块内 L2 归一化，为大规模漏洞家族细分与海量流量去重提供超低碰撞指纹空间。
