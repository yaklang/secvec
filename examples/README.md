# SecVec 接入示例

示例使用本地输入，不向外部发送流量。在仓库根目录使用 Go 1.22.12 或更新版本运行。`CGO_ENABLED=0` 和 `CGO_ENABLED=1` 都能运行下列程序。启用 CGO 时需要 C 编译器。

## 从一条输入开始

| 目的 | 运行命令 | 重点看什么 |
| --- | --- | --- |
| [检测任意字节](06_payload/main.go) | `go run ./examples/06_payload` | `DetectPayload` 返回整份输入的告警、复核、覆盖缺口和证据范围 |
| [检查完整 HTTP 请求](07_http/main.go) | `go run -tags minirehs_regions ./examples/07_http` | 启用 HTTP/1 线格式校验，独立声明采集状态 |
| [解释统一结果](08_result/main.go) | `go run ./examples/08_result` | 区分风险来源、段分类置信度、证据与不确定性 |
| [记录旁路建议](09_shadow/main.go) | `go run -tags minirehs_regions ./examples/09_shadow` | 分别输入完整、完整性未知和截断的请求 |
| [并发复用工作区](10_workers/main.go) | `go run -tags minirehs_regions ./examples/10_workers` | 4 个 Worker 共享只读计划，处理 100 条请求，分别关闭工作区 |
| [配置业务策略](11_policy/main.go) | `go run ./examples/11_policy` | 比较零值策略和指定来源的分数策略，示例阈值没有经过业务校准 |
| [识别请求的业务类型](12_business/main.go) | `go run -tags minirehs_regions ./examples/12_business` | 在本地拟合搜索和订单两类业务中心，比较同一对象与不同数组元素中的字段关系 |

示例 12 需要包含 `InspectBusiness` 的开发版本。业务分类只供观察和分组统计，不参与告警、放行或复核决策。接入时使用经授权的离线业务标签，在独立来源上核对各类准确率和未知比例。请勿把同一模板换值后的副本当成多个独立来源。

运行 `go run -tags minirehs_regions ./examples/12_business -content` 可体验内容分类。最后三条合成请求演示了同一段文本和 HTML 由不同角色提供时，模型如何区分渲染和摘要。第一条使用分段消息，第二条交换两种内容的归属，第三条把角色和内容拆进不同的对象。预期标签依次为 `render`、`summarize` 和空字符串。标签只表示示例中定义的工作类型。

要用五条合成请求检查从拟合、保存到旁路统计的流程，可以在仓库根目录运行以下命令。`-demo-dir` 只创建新目录，遇到已有目录会退出。

```sh
work=$(mktemp -d)
go run -tags minirehs_regions ./examples/12_business -demo-dir "$work/demo"
go build -tags minirehs_regions -o "$work/scale" ./cmd/secvec-scale-bench
"$work/scale" -mode shadow -wire -capture-complete -workers 1 -runs 1 \
    < "$work/demo/frames.bin" > "$work/plain.json"
"$work/scale" -mode shadow -wire -capture-complete -workers 2 -runs 1 \
    -business-model "$work/demo/model.bin" < "$work/demo/frames.bin" > "$work/business.json"
"$work/scale" -mode shadow -wire -capture-complete -workers 2 -runs 1 \
    -business-observe -business-aliases "$work/demo/aliases.json" \
    < "$work/demo/frames.bin" > "$work/relations.json"
"$work/scale" -mode shadow -wire -capture-complete -workers 2 -runs 1 \
    -business-model "$work/demo/bound.bin" -business-aliases "$work/demo/aliases.json" \
    < "$work/demo/frames.bin" > "$work/bound.json"
```

四份结果的 `reference_sha256` 应一致。默认词表下有两条 `matched`。第五条请求使用业务别名，绑定词表后增加到三条。第三条把订单字段放在不同数组元素里，保留 `distant`。第四条正文与声明的类型冲突，在 `business_gaps.container_conflict` 中计数。

没有业务标签时先看 `relations.json` 的 `business_relations`。同一请求可以有多种关系。`relations.json` 和 `bound.json` 使用相同词表，`business_relation_sha256` 应一致。绑定模型遇到缺失或不匹配的词表会在回放前报错。请按可信服务配置选择模型和词表。示例仅检查接入流程，吞吐和精度请用独立的大样本评估。

`minirehs_regions` 启用结构化 HTTP 请求检测。它与是否开启 CGO 相互独立。`secvec_training` 只在使用额外的离线特征导出和训练接口时需要。旁路示例无需外部排序模型。

## 生产旁路接入

1. 从网关或代理取得一份边界明确的请求。HTTP/2 和 HTTP/3 要先由可信上游转换，保留重复字段及顺序。只有适配器确认完整采集时才传 `HTTPInputComplete`。输入完整性未知时用 `HTTPInputUnknown`，已知截断时用 `HTTPInputPartial`。
2. 原始 HTTP/1.x 请求使用 `WireMessage: true`。分块正文要带完整分块边界。已解压或重建的记录按实际字节调整长度和传输标记。解析失败、编码不支持、缺失及超预算要单独计数。
3. 每个处理协程复用一个工作区，保持输入在调用期间不变。`DetectInto` 和 `ShadowInto` 的检测明细借用工作区。复用前消费完毕。`DetectionResult` 和旁路建议可以独立持有。停止接收任务并等待扫描结束后调用 `Close`。
4. `RiskScore` 要结合 `RiskSource` 和模型版本理解。内置适配器的 `AttackProbability` 为空。证据坐标是原始输入中的字节半开区间 `[Start, End)`。`Localized=false` 时范围可能覆盖整个字段或段落。
5. 先保留原生 `Alert`、`Review`、覆盖状态和错误，再统计建议。`ALLOW` 表示当前策略无干预建议，`OBSERVE` 表示仅观察，`REVIEW` 表示需要复核，`WOULD_BLOCK` 用于统计可能阻断的请求。`ShouldBlock` 和 `WouldBlock` 都不会修改流量。日志避免包含请求正文、Cookie、凭据和完整 URL。

详见[输入契约与策略](../README.md#shadow-deployment)、[接入与离线评估指南](../docs/ADVANCED.md)及[向量维度](../docs/DIMENSIONS.md)。

## 向量、训练和流量分析

| 示例 | 运行命令 | 用途 |
| --- | --- | --- |
| [01](01_explain_tiers) | `go run ./examples/01_explain_tiers` | 观察 64、128、256 维向量的共同前缀、白盒特征与解释 |
| [02](02_train_and_eval) | `go run ./examples/02_train_and_eval` | 本地训练、评估、降维、增量学习和模型序列化 |
| [03](03_http_and_wire_pipeline) | `go run ./examples/03_http_and_wire_pipeline` | 双向 HTTP 流、传输层特征、级联分类和聚类 |
| [04](04_wild_github_audit) | `go run ./examples/04_wild_github_audit -split=wild_holdout -decisions-json` | 分别统计 `PredictPayload2x` 和 `DetectPayload`，列出复核、覆盖与证据区间命中。将 `-decisions-json` 换成 `-show=0` 可查看分类器的家族明细 |
| [05](05_long_doc_and_waf_ndr) | `go run ./examples/05_long_doc_and_waf_ndr` | 长文分段、代码围栏、证据定位和会话分析 |

## 数据集与使用范围

- [Payload 示例](datasets/payloads_hackskills_patt.jsonl)包含按家族整理的测试内容与正常业务文本。仅用于离线分析。
- [HTTP 与传输层示例](datasets/http_flows.jsonl)包含 15 个场景，演示请求、响应与会话特征。不能用这组小样本估计生产误报率。
- [公开回归集](datasets/wild_github_benchmark.jsonl)共 11,033 条，包括开源测试数据、代码、技术文档、前端产物和长文夹带样本。`wild_train` 与 `wild_holdout` 分开维护。3,554 条 `wild_holdout` 已多次参与开发评测，需要另留独立来源验证泛化。
- [客户端标识样本](datasets/crawler_identity_holdout.jsonl)按发布者分组，见[许可](datasets/crawler_identity.LICENSE)。User-Agent 字符串本身无法证明客户端身份。

接入自有数据前确认来源、许可和脱敏范围。把父样本、字段、编码衍生和近重复分配到同一分区。不要用模型预测替代审核标签。参阅[数据准备指南](../docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md)。
