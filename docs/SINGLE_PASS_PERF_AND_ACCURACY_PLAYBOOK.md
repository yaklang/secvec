# Minirehs + SecVec 单趟架构性能与精度实战排障手册

> 本文沉淀自 `minirehs`（PR #15）+ `secvec`（PR #32）单核 300+ Mbps 单趟声明式架构攻坚、全量 `160,402` 条语料精度恢复（反超 `v0.4.2`）、双后端一致性对齐与多平台 CI 加固全过程的实战经验。目的是把经过真实踩坑验证的**诊断手段、根因套路、反模式清单与发布门禁**固化在代码仓里，后续再遇吞吐回退、漏报/误报飙升、双后端差分或偶发 `-race` 失败时，可以在十分钟内直击根因。

---

## 一、不可妥协的四条架构与质量红线

任何性能优化或精度修复都必须同时守住以下四条红线，不能为了某一项指标妥协另一项：

1. **严格单趟声明式架构（Zero Imperative Rescans）**
   - 输入只走「Minirehs 编译期计划单趟扫描 → 结构化 Facts / ActionFacts → SecVec 投影与判定」。
   - **禁止**在 Go 侧对字段或原始请求做 `strings.*` / `bytes.*` / `regexp.*` 二次扫描，**更禁止手写字节循环**（如手写 `hasSubBytes` / `findByte` 循环扫描 body）去变相绕过 AST 门禁。
   - **禁止**重新引入独立 `fastScreen` 二次预扫或大块旧版多趟逻辑（例如直接搬运历史冻结分支会让单核吞吐跌回 ~50 Mbps 并引入数千条双后端差分）。
2. **双后端强一致（`CGO=1` vs `CGO=0` Parity）**
   - 全量语料（`160,402` 条，覆盖 `http / query / form / json / payload` 五模态）上，C99/CGO 与 Pure-Go 必须满足：
     - `Decision diffs == 0`（告警、复核、完整度、家族判定完全一致）；
     - `Risk diffs (> 1e-4) == 0`（仅允许 ARM64 NEON/FMA 带来的 `<= 1e-4` 浮点尾差）。
3. **单核吞吐与零分配底线**
   - 核心基准：WCP `20,000` 包（`48,863,111 B`），`GOMAXPROCS=1` 锁核交替无探针墙钟；
   - 保持单核 `~300 Mbps` 架构量级（目标 `<= 1,300–1,475 ms`），稳态堆分配 `<= 5 B/op`、`NumGC == 0`。
4. **良性防线与防过拟合纪律**
   - 总良性误报 `AllBenFP <= v0.4.2 (1.75%)`，`wcpBen FP == 0`，`ZeroGateBen FP == 0`，`AllBenInc` 持续优于 `v0.4.2`；
   - **严禁**在 `training_eligible=false` 评估批次上训练、调参或硬编码样本特例字面量。

---

## 二、性能排查方法论：从"盲猜优化"到"0.1 ms 级手术"

### 1. 第一法则：先做「同机双版本互斥 X-Ray」，切忌一上来就顺着 `pprof` 盲追

#### 实战踩坑：`pprof` 在高频 CGo 下的典型假象
- 在 `GOMAXPROCS=1` + `runtime.LockOSThread()` 下，当慢字段导致每包触发多次额外 cgo 往返（如 `_Cfunc_ragel_pk_exec_actions`）时，`pprof` 会显示高达 `9%–13%` 的 `runtime.pthread_cond_signal` / `pthread_cond_wait` 与 `reentersyscall` / `exitsyscallTryGetP`。
- **教训**：这**不是** Go runtime 调度器的 bug，而是高频 cgo 调用的副产品。不要钻进 Go `runtime/proc.go` 浪费时间——把跌入慢路径的字段压回 C99 零动作快路径后，这部分系统调用占比会自动消失。

#### 标准排查手段：100% 覆盖互斥墙钟 X-Ray（按良性/攻击拆列）
遇到吞吐相比历史快版本回退（哪怕几百毫秒），第一时间用临时自动恢复脚本对 **「历史快版本（OLD） vs 当前版本（NEW）」** 在同一台机器上跑出完全同口径的 6 组互斥指标，并**强制拆开 `BENIGN` 与 `ATTACK` 两列**：

1. **`pk_run_packet`**：C99 线协议拆帧总耗时；
2. **`exec_init` + `exec_cont`**：C99 首趟动作扫描 + 慢字段二次 cgo 续扫的耗时与调用次数；
3. **`EOF` 三件套**：`ZeroEOF` + `B64EOF` + `DecEOF` 的唤醒次数、命中次数、总耗时；
4. **`SlowField` 细分**：`LIVE` 字段数与单字段微秒数、`SKIP_DBL`、`NEED`、`SAMPLED`、`ZERO_EOF_RDY`；
5. **`FastCommit + Loop`**：Go 侧快路径提交与字段遍历循环耗时；
6. **`ProgStats` 编译表画像**：`acStates`、`stride`、表体积（KB）、`prodDFAs`、`parDFAs`、`subs`、`flags`、`rawSOI` / `trimSOI`。

> **实战案例（`8955b4e 1,616 ms` vs `3f9bdf4 2,235 ms`，净差 `+619.0 ms`）**
> 一张 20 秒的同机 X-Ray 直接把全部 `+619 ms` 精准对账到 0.1 ms：
> - **83% 的总时间花在良性包上**（良性 `275 µs/包` vs 攻击 `62 µs/包`），因为攻击包常早停命中，而良性包必须完整走完所有未拦截的检查；
> - **`EOF` 暴涨 `+221.4 ms`**（`118.1 -> 339.5 ms`）：仅新增 5 个子机就把 `ZeroEOF` 翻倍、`DecEOF` 翻近 3 倍、`B64EOF` 净增 `+59 ms`；
> - **反直觉的 `SlowField` `+212.9 ms`**：`LIVE` 字段数其实已腰斩（`27,442 -> 14,071`），但单字段耗时暴涨 **2.6 倍**（`12.5 -> 32.9 µs`），且 `SKIP_DBL` 翻倍（`48 -> 106 ms`）；
> - **`exec_init + exec_cont` 净增 `+100.3 ms`**：`exec_cont` cgo 调用大降 60%（省 `-99 ms`），但 `exec_init` 因 AC 表扩至 `6.4 MB` 及新增 `B64_ZERO` 涨了 `+200 ms`；
> - **`FastCommit + Loop` 涨 `+69.8 ms`**（`208 -> 278 ms`）。
>
> 没有这张表之前，在 Go 子机里连续微调 3 小时只省了 `~145 ms`；拉出对照表后，全部 4 块大头瞬间暴露。

---

### 2. 三大高频性能杀手与标准解法

| 杀手类型 | 典型症状（如何识别） | 根治方案（不要治标） |
| :--- | :--- | :--- |
| **A. 99% 空跑的 `OnEOF` 子机** | 子机统计显示调用数万次、命中极少（如 `scalarStream` `46,287` 次调用 `46,169` 次返回 0，空跑率 `99.75%`；`wireB64Cold` `13,825` 次唤醒 `0` 命中；`sub[30]` 唤醒 `117,001` 次） | **不要只优化 Go 函数体！** 打出「`sub[id]` × 唤醒 `flag[id]` 直方图」，把前置门控下沉到 C99 `SubEOFGuard`（`byteMask`、长度区间、`SubEOFSubsetGuard`、`OrActiveChain`、`OrMinNest`、`SkipTracks`、`FlowBinding.SkipSubMachines`），让 C99 直接判 `pending_eof_subs == 0` 跳过整个 Go 回调。 |
| **B. 良性字段掉出 C99 零动作快路径** | 良性 `PK_OUT_ACTION_LIVE` 字段数居高不下（如 `21,801` 个良性字段跌出零路径，连带触发 `16,664` 次额外 `ragel_pk_exec_actions` cgo 往返） | 打出 `LIVE kickout reasons`（`yield` / `dirty_slot` / `dirty_chain` / `b64_emit` / `dec_slot_chain` / `non_allow_flag`）与 `Top LIVE kickout flags` 直方图。堵死高频良性踢出源，将纯编码/纯 B64 无害字段收编进 `PK_OUT_ACTION_DEC_ZERO` / `PK_OUT_ACTION_B64_ZERO`；切忌为极少数长尾样本引入高频短字面量触发器。 |
| **C. 热路径堆分配与大块清零** | `B/op > 5`、`NumGC > 0`，或 `pprof` 出现 `memclrNoHeapPointers` / `mapaccess2_faststr`，或 Go 1.23 下 `TestHTTPShadowWorkers` 报 `warm shadow allocations: 1` | 1. 临时缓冲全部挂到 `HTTPRegionWorkspace` / `pkWorkerNative` 复用，配合零拷贝视图避免切片逃逸；<br>2. 大表重置用**密集 ID + `gen` 代次懒清零**和 `DirtyFlagWords` 稀疏位图清零，禁止每字段全量清零；<br>3. 冷求值器（`cold_eval.go`）必须复用零分配 Reader（`DeclarationReader` / `VariantReader`），严禁每调用 `new`/alloc。 |

---

### 3. 测速纪律与防踩坑清单

1. **唯一判据：交替成对无探针墙钟**
   - 正式测速必须关闭 `-cpuprofile` 和一切计时打点，固定 `GOMAXPROCS=1`，跑交替配对 `A-B / B-A / A-B`（探索至少 3 对，定版 5 对）；
   - 同时核对输出 JSON 的 `Sig`（告警签名逐位一致）、`Alert`、`Review`、`Incomplete`、`Memory`、`Allocs`、`NumGC == 0`。
2. **机器独占检查**：测速前先确认无其他 `wall_*` / `paired_*` / `go test` 后台进程抢占 CPU。
3. **强制禁止无超时阻塞 stdin**：所有通过 stdin 读帧的命令（如 `wall_bin http < "$SNAP/wcp.frame"`）必须确认 `<` 重定向完整并带超时保护——曾因误写 `-frame "$WCP"` 漏掉 `<` 导致进程静默挂死 29 分钟。
4. **严格执行"无收益即回滚"**：交替中位数无净收益、或导致缓存/P99 回退、或导致任意 1 条非预期精度丢失的优化实验，立即回滚并记录原因，绝不带着负优化继续叠加。

---

## 三、漏报 / 误报（FN / FP）攻坚方法论

### 1. 四步工程闭环

1. **8 秒全量双后端体检**
   - 每波改动同时运行 `paired_cgo1` 与 `paired_cgo0` 扫完 `160,402` 条语料，用 `scorecard` 输出 `panel × mode × family × source` 对照表，同步校验 `CGO=1` vs `CGO=0` 零差分。
2. **按「结构根因桶」聚合归因（拒绝逐条打补丁）**
   - 永远按 `(mode, baseline_source, family, location, 缺失的协议/语言结构桶)` 统计 Top 根因，一刀解决一整类问题：
     - *实战范例 1*：`PropertyIdentity.ValueMask` 掩码过宽 → 修 1 处根因净砍 **~1,000 条良性误报**；
     - *实战范例 2*：`fact_fold.go` 误设 `focus: true` 抹掉 refocus 区分 → 修 1 处干掉 **`10/12` 的 `wcp` 误报 + `45` 条 `P2` 误报**；
     - *实战范例 3*：Cookie `DuplicateUnknown` 归类偏差 → 修 1 处消除 **`574` 条良性 Incomplete**；
     - *实战范例 4*：`evalScalarProveRare` 掩码位误拦 → 修 1 处一次恢复 **133 条唯一 payload（约 `665` 行跨 5 模态）**。
3. **严格单趟声明式落代码**
   - 优先落入优先级顺序：① `plans/*` 线协议语法 → ② `vecplan/*` 预计算位图 → ③ `rules_*_stream.go` 流式子机 + `SubEOFGuard` → ④ `ActionFacts` O(1) 协议关联 → ⑤ 严格冷门控的零分配已编译求值器（`cold_eval.go`，且必须保证干净 WCP 字段 0 触发）。
   - **必须拦截的典型反模式**：
     - 手写 `wireHasSubBytes` / `wireHasByte` / `containsMIMEFoldASCII` 扫描 body、path、JSON 字符串（哪怕没直接调 `bytes.Contains`，仍是 O(N) Go 二次扫描，既违规又拖慢热路径）；
     - 拿 `rawReq` 重新扫 `\r\n\r\n` 找 body 边界（应直接由 Pass-1 线协议字段记录偏移）；
     - 任何语料特化硬编码（如硬编码排除前缀 `"X-R"` 或直接扫 `"role=admin"`）。
4. **分层管理目标，守住精准度边界**
   - 报告与验收明确区分 **非自然语言（Non-NL）** 与 **自然语言主导类**（`AtkPromptInjection`、`AtkBusinessLogic`、`AtkPhishing`、`AtkDLPSecretPII`、`AtkPolicyAbuse`）；
   - **第一梯队（~20 个经典 Web/协议家族）**：语法结构明确，通过单趟声明式特征与按需 `morpheme` 完全可推至 `95%–99%+`；
   - **第二梯队（历史低信号家族）**：先补齐结构化家族的通用声明式语法（`CSVFormula`、`GraphQL`、`Shellcode`、`CloudK8s`、`GRPCProto`、`DocMalware` 等）；对缺乏业务上下文就与正常流量强撞车的纯语义类（如 `AuthTamper`、`CSRFClickjack`），必须以 `AllBenFP <= v0.4.2` 与 `ZeroGateBen == 0` 为硬约束，绝不靠拉高误报换虚高召回。

---

## 四、双后端一致性（CGO=1/0）与并发池残留排雷清单

### 1. CGO=1 vs CGO=0 差分高频根因（按排查优先级）

1. **解码/统计同步时序不一致**：C99 侧若在 `TrackRaw OnEOF` 之后才把解码计数（如 `NullBytes` / `PctCount`）同步到 `TrackStats`，而 Pure-Go 在 `TrackRaw OnEOF` 之前已同步，就会在边界样本上产生数十条差分 → 保持两边同步时机严格一致，并用单测（如 `TestRawEOFDecodeCountersParity`）锁死。
2. **编译期/运行期剪枝掩码不同步**：检查 `flow_actions.go`（如 `parent.parentMask` 负剪枝）与 `packet_kernel_fast.c` / `stream_fast.c` 的标志位判断是否完全等价。
3. **零路径（`zeroLane` / `DecZero` / `B64Zero`）字段遗漏**：检查 `populateZeroLaneBody` 是否漏填 `rawSketch.cnt`、`TrimSpaces`、`Freq` 等，以及 `PK_OUT_ACTION_ZERO` 在 `regionEOF == nil` 时的状态回退。
4. **CGO 与 Pure-Go 浮点尾差判别**：若仅出现 `risk` 列 `<= 1e-4` 差异（如 `0.000060`），属正常 FMA/NEON 舍入；一旦出现任何 `> 1e-4` 风险差或任意 1 条决策/家族差，必为真实逻辑 bug，须立刻查清。

### 2. 最隐蔽的 CI 杀手：`sync.Pool` 跨请求状态残留（`FuzzDissectHTTP` 案）

- **典型表现**：本地单独跑 `go test -run FuzzDissectHTTP` 秒过，甚至带 `-tags minirehs_regions` 也全过；但 GitHub CI 的 **`ARM64 NEON CGO Parity & Race Suite`**（使用**默认 build tag**、运行全包 `go test -race -count=1 ./...` 约 5 分钟后）在 `FuzzDissectHTTP/seed#0` / `seed#2` 报错：
  `HTTP field 0 changed ordering or payload prefix`。
- **根本机理**：`DissectHTTP` 从全局 `flowScratchPool` 复用了被前面数百个测试弄脏的 `httpFlowScratch`（连带底层的 `pkWorkerNative`、`zeroLane`、`execLane`、`httpProtocolFacts`、`httpWireIntegrityState`），而 `DissectHTTPParamsInto` 用的是全新零值 `FlowWorkspace{}`。只要**任意一个新增结构体字段漏了 `reset()` 清零**，或者 `execClean` / `zeroLane` 在某条 `needGoField` / 错误路径上没复位，就会在全包污染后复现！
- **永久防范清单**：
  1. 给 `httpProtocolFacts`、`httpWireIntegrityState`、`httpParamConflictLedger`、`httpFastSink`、`pkWorkerNative`、`httpFlowScratch` 每增加 1 个字段，**同步检查 `reset()` 是否显式清零**；
  2. 推送 PR 前，必须用 **默认 build tag** 跑完整 `go test -race -count=1 ./secvec_tests`（而不只是 `-run FuzzDissectHTTP`），并保持 `TestDissectHTTPPoolReuseAndRace` 覆盖多模态污池复用场景。

---

## 五、双仓协作与 Pre-Push 必过检查清单

### 1. 双仓依赖纪律
- 本地联调允许使用隔离目录的 `GOWORK=.../go.work`；
- **提交与最终验证必须切回 `GOWORK=off`，且 `secvec/go.mod` 不得包含任何 `replace`**，必须精确 pin 到已推上远端 PR 的 `minirehs` commit SHA（先推 `minirehs` PR → 等关键检查确认 → 再 `go mod` pin 推 `secvec` PR）。

### 2. 推送前 6 项硬检查（少跑一项都容易 CI 翻车）

1. **格式化与静态检查**（曾多次因单个新增测试文件忘 `gofmt` 导致 `CI/Lint` 11 秒挂单）：
   ```bash
   gofmt -w .
   CGO_ENABLED=1 go vet ./... && CGO_ENABLED=0 go vet ./...
   ```
2. **四组构建组合全部编译通过**（`GOWORK=off`）：
   - 默认 tag（`CGO_ENABLED=1`）
   - `-tags minirehs_regions`（`CGO_ENABLED=1`）
   - `-tags "minirehs_regions secvec_training"`（`CGO_ENABLED=1`）
   - 纯 Go（`CGO_ENABLED=0`）
3. **全部架构纯净门禁通过**：
   - `TestArchGate` / `TestZeroImperativeStringRescans` / `TestCompiledFieldPlansDoNotRescan` / `TestC99DomainPurityGate`；
   - `secvec` 的 `TestHTTPShadowWorkers` 需在 Go 1.23 下验证 `warm shadow allocations == 0`。
4. **全包默认 tag `-race` 回归**：`GOWORK=off CGO_ENABLED=1 go test -race -count=1 ./secvec_tests`（防 `sync.Pool` 跨请求残留）。
5. **临时诊断文件零残留**：提交前确认已删除所有 `diag_*_tmp_test.go`、临时打点脚本和调试补丁，`git status` 干净。
6. **高频安全存档 + 盯绿 CI**：每完成一个清晰里程碑（或每 1–2 小时净收益）立即推远端存档防环境意外；推送后立即用 `gh pr checks` 确认两仓 CI 全部翻绿再进入下一波攻坚。
