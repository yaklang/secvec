<p align="center">
  <img src="site/assets/img/hero-banner.svg" alt="SecVec v0.3.5 — Context-Aware Security Detection &amp; HTTP Traffic Intelligence" width="940">
</p>

# SecVec

[![CI](https://github.com/yaklang/secvec/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/secvec/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/yaklang/secvec.svg)](https://pkg.go.dev/github.com/yaklang/secvec@v0.3.5)
[![Release](https://img.shields.io/github/v/release/yaklang/secvec?color=b23927)](https://github.com/yaklang/secvec/releases/tag/v0.3.5)
[![License](https://img.shields.io/badge/license-MIT-177669.svg)](LICENSE)

**Context-Aware Security Detection & HTTP Traffic Intelligence**

具备业务上下文理解能力的轻量级安全检测与 HTTP 流量分析引擎。

SecVec is a Go library for examining **arbitrary bytes** or **one HTTP request**. It runs locally on the CPU and ships with its own classifiers. A gateway, WAF, NDR sensor or proxy can use the result to triage alerts, inspect an API parameter or locate evidence in a long document.

**v0.3.5** adds Ghost Bits (`(byte) ch` / `ch & 0xFF` narrowing-cast) defense across payload and HTTP inputs (including `%uXXXX` / `%25uXXXX`, double-`%` UTF-8, HTML numeric entities, `0xXX00` NUL extension truncation, and close-proximity multi-plane syntax clusters), dual-view HTTP smuggling & 20+ XFF/Real-IP/routing trust-header poisoning checks with all-base IPv4/IPv6 canonicalization, structured XML/SOAP, GraphQL, recursive Protobuf Wire-AST, Multipart/HPP differential and anti-padding sentinel completeness (`VerifiedBusinessRead`), **two-tier multi-format deserialization** (`SerializedContentFlags` / `HasSerializedContent()` / `SerializedFormats()` — raising threat `Alert = true` strictly on dangerous gadget/JNDI/JDBC/RMI/proxy/execution sinks while reporting benign serialized containers/DTOs without false threat alerts across Java `ACED0005`/Hessian/XStream/Fastjson/Jackson, PHP POP/Phar polyglot, Python Pickle `v0–v5`, .NET, Ruby Marshal, plus prototype pollution) as well as XInclude/SSI/XSLT/JWT/LDAP/SSRF/quote-concatenated EL differentials, a 12-class business parameter domain lattice with dynamic route folding and request-response exchange context (`AnalyzeExchangeInto`), and retrained `v0.3.5` embedded `.svmodel` and `http_multi.svhf` classifiers on `minirehs v0.2.5`. Start with a mirrored copy of traffic. The caller owns enforcement. Optional semantic ranking needs separate models.

[Website / 中文](https://yaklang.io/secvec/) · [Examples / 中文](examples/README.md) · [Upgrade](#upgrading-from-v0212) · [Benchmarks](#detection-quality) · [Integration guide](docs/ADVANCED.md) · [Release notes](https://github.com/yaklang/secvec/releases/tag/v0.3.5)

**For maintainers · 算法维护**　SecVec 基础攻击检测进入长尾维护阶段。遇到大面积漏报、误报或覆盖下降时，优先解决共同根因。参见[长尾排查与主要矛盾处理方法](CONTRIBUTING.md)。

## Quick start

Use Go **1.22.12** or later. In an existing module, run just the last command.

```sh
mkdir secvec-demo && cd secvec-demo
go mod init example.org/secvec-demo
go get github.com/yaklang/secvec@v0.3.5
```

Both `CGO_ENABLED=0` and `CGO_ENABLED=1` work. The latter requires a C compiler. The `minirehs_regions` tag enables the structured HTTP detector with either backend. The two programs below are independent. Save one at a time as `main.go`.

### Payload detection

Run `go run .`. Load the model once per process. `DetectPayload` returns a document decision with the winning evidence even when the input spans several segments.

```go
package main

import (
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

func main() {
	model, err := sv.DefaultPayloadModel()
	if err != nil {
		log.Fatal(err)
	}
	r, err := model.DetectPayload([]byte("Find a blue notebook"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("alert=%t review=%t incomplete=%t family=%q bytes=[%d,%d)\n",
		r.Alert, r.Review, r.Incomplete, r.Family, r.Evidence.ByteStart, r.Evidence.ByteEnd)
}
```

Use `model.DetectPayloadResult(raw, sv.PayloadResultOptions{})` for a unified result. For sustained load, [PayloadWorker](payload_worker.go) gives each processing lane its own scratch space. Close the worker after the last call.

### HTTP request detection

Run `go run -tags minirehs_regions .`. This example supplies one complete HTTP/1.1 wire message. In a service, initialize the detector and configuration once and reuse the workspace **per processing lane**.

```go
package main

import (
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

func main() {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		log.Fatal(err)
	}

	var w sv.HTTPRegionWorkspace
	w.SetFramingOptions(sv.HTTPFramingOptions{WireMessage: true})
	raw := []byte("GET /search?q=blue+notebook HTTP/1.1\r\nHost: shop.invalid\r\n\r\n")
	r, err := d.DetectResultInto(raw, cfg, nil, &w, sv.HTTPInputComplete)
	closeErr := w.Close() // DetectionResult owns its data.
	if err != nil {
		log.Fatal(err)
	}
	if closeErr != nil {
		log.Fatal(closeErr)
	}
	fmt.Printf("alert=%t review=%t complete=%t issues=%d risk=%s/%.5f\n",
		r.Alert, r.Review, r.Coverage.Complete, r.Coverage.Issues, r.RiskSource, r.RiskScore)
}
```

| More runnable examples | What to look for |
| --- | --- |
| [Read the result](examples/08_result/main.go) | Risk source, classification, evidence and uncertainty |
| [Record shadow decisions](examples/09_shadow/main.go) | Complete, unknown and partial captures |
| [Run a bounded worker pool](examples/10_workers/main.go) | Shared plan, worker ownership, backpressure and shutdown |
| [Compare policies](examples/11_policy/main.go) | Native decisions and source-specific advice |

## Unified detection result

Check the returned error first. [DetectionResult](detection_result.go) owns its data. A caller can keep it after the input or workspace is reused.

| Field | Interpretation |
| --- | --- |
| `RiskScore` and `RiskSource` | A score on the named model's scale. `payload_evidence` measures document evidence. `http_request` comes from the request forest before contextual resolution. An empty source means no usable score. |
| `Confidence` and `AttackProbability` | Confidence, when present, belongs to the winning segment's class. The built-in adapters leave attack probability `nil`. A score of 0.8 does **not** mean an 80% attack probability. |
| `Family` and `Attribution` | The supported behavior and its source. An empty family means the detector could not attribute one. |
| `Evidence` | Original byte interval `[Start, End)`. `End <= Start` means no proven interval. With `Localized=false` the span can cover a whole field or segment. `Decoded` describes the evidence. Field rank is one-based, or zero outside Top-K. |
| `Coverage` | Input and payload bytes, segments, candidate counts and gaps. Deselected fields participated in selection. Omitted fields have no vector. Optional syntax has its own limits. |
| `Uncertainty` | Flags can coexist, including unverified capture, limited syntax, missing score or an ambiguous context. |
| `Alert` and `Review` | Native detection and unresolved review. An alert can coexist with a coverage gap. Report reviews separately from detections. |
| `ProtocolAnomaly` and `PolicyViolation` | Protocol observations and HTTP profile flags. Either can occur on a benign request. |
| `SerializedContent` | Format-verified serialized object or archive flags (`HasSerializedContent()`, `SerializedFormats()`). Populated for both benign serialized containers (`Alert=false`) and dangerous gadget chains (`Alert=true`). |

Call `advice, err := result.Recommend(sv.DetectionPolicy{})`. The zero policy preserves native alerts on complete, resolved inputs, recommends review on incomplete or unresolved inputs and disables block advice. A [Recommendation](detection_result.go) contains `Alert`, `Review` and `Block`.

A custom `DetectionPolicy` must match the score source. Choose a positive `AlertAt` and optional `ReviewAt` and `BlockAt` using separate, representative calibration data. Cuts include ties and can change advice in either direction. Invalid policies or missing scores for an explicit policy return review and an error. `ShouldAlert`, `ShouldReview` and `ShouldBlock` discard that error. Use `Recommend` at the integration boundary. No method sends a response or drops traffic.

## Shadow deployment

Mirror one request to `HTTPDetector.ShadowInto`. It calls `DetectInto` once, then returns borrowed detection details and a detached [HTTPShadowDecision](http_shadow.go). Track `Action`, `Status`, `Issues` and `Reasons` alongside native alerts and errors. The shadow policy is experimental and separate from `DetectionPolicy`.

| Action | What the caller learns |
| --- | --- |
| `ALLOW` | The shadow policy found no reason to intervene on this observation. |
| `OBSERVE` | Keep the event for analysis. Capture may be unverified or evidence insufficient for stronger advice. |
| `REVIEW` | A review is pending, detection was incomplete or the scan failed. Check the error and reason flags. |
| `WOULD_BLOCK` | The shadow criteria were satisfied. Count `advice.WouldBlock()` and independently verify outcomes before considering enforcement. |

### Input contract

- **HTTP/1.x wire** — Supply exactly one delimited request. Use `HTTPWire1` or set `HTTPFramingOptions{WireMessage: true}`. Preserve chunk framing, the terminating chunk and trailers. Never pass a connection, an arbitrary fragment or several pipelined requests together.
- **Reconstructed record** — `HTTPRecord1` accepts an independently delimited record. Standalone workspaces default to this framing. If an upstream de-chunks or decompresses, make all remaining transfer metadata and lengths agree with the supplied bytes. Set `ContentDecoded` only for trusted decoded records or conversions.
- **HTTP/2 and HTTP/3** — A trusted adapter must validate and decode each stream, translate pseudo-headers, preserve duplicate fields and their order, and supply the entity in an HTTP/1 representation. Use `HTTPConverted2` or `HTTPConverted3` on the plan. Evidence offsets refer to that representation.
- **Capture** — Use `HTTPInputComplete` only when the adapter knows it captured a whole message. Otherwise use `HTTPInputUnknown` or `HTTPInputPartial`. A Content-Length header alone proves nothing. Count truncation, budget exhaustion, unsupported encodings, framing errors and unparsed requests separately. Keep findings and route gaps for review or a more capable parser.

## Architecture and business context

```text
Payload → segments → local evidence + document context → detection result

HTTP → single pass ┬→ global request vector ───────┐
                   └→ N candidate fields → Top-K ──┴→ request, value and review stages
                                                      ↓
                                                 detection result → caller policy
```

The [minirehs](https://github.com/yaklang/minirehs) Ragel scanner updates shared features while it reads the input. The HTTP detector dissects the request once. It uses field position, structure and selected local values to interpret global evidence. A query name, a Cookie value and a JSON string can contain identical text with different meanings. Decoding and mapping are bounded. Selection determines which fields receive further analysis. It does not classify them as attacks.

The payload detector combines local evidence with document features such as code, prose, configuration text and fenced examples. A frozen HTTP profile can separately flag business constraints. Review recurring errors by application, role and encoding before adapting a local model.

`DefaultHTTPScreenConfig` permits up to 8,192 candidate fields, 128 KiB aggregate field payload and a 128 KiB decoding limit. The selection policy uses `MinK=2`, `MaxK=32` and `ExpandAt=0.05`, subject to available fields. `DefaultHTTPMultiConfig` starts with 1,024 fields. These caps do not replace a service-level request size limit. Changing N, K or byte budgets changes the population the model sees.

## Detection quality

The [frozen engine](https://github.com/yaklang/secvec/commit/0dc38e265d5a738a3c605892c8fa80cbf1bb51d4) uses the embedded models. The HTTP comparisons use `DetectInto` with `DefaultHTTPScreenConfig`, the default record representation and no profile. Counts are paired against v0.2.12. CGO and Pure Go agreed on these decisions.

| Input and API | Positive / negative | Hits (rate) | Misses | False alerts (rate) | Review | Incomplete |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Wild · `DetectPayload` 128d | 1,709 / 1,845 | 1,626 (95.14%) | 83 | 4 (0.217%) | 3 (0.084%) | 0 (0.000%) |
| Wild · `DetectPayload` 64d | 1,709 / 1,845 | 1,608 (94.09%) | 101 | 4 (0.217%) | 4 (0.113%) | 0 (0.000%) |
| WCP · all seven panels | 39,738 / 760,000 | 39,644 (99.76%) | 94 | 190 (0.025%) | 3,333 (0.417%) | 2,340 (0.293%) |
| WCP · included subset | 10,000 / 10,000 | 9,976 (99.76%) | 24 | 1 (0.010%) | 47 (0.235%) | 34 (0.170%) |
| CSIC · anomaly labels | 25,065 / 36,000 | 7,887 (31.47%) | 17,178 | 0 (0.000%) | 0 (0.000%) | 0 (0.000%) |
| Business HTTP · development | 0 / 6,537 | — | — | 14 (0.214%) | 3 (0.046%) | 0 (0.000%) |
| Successful API fixtures · 12 sources | 0 / 3,523 | — | — | 9 (0.255%) | 12 (0.341%) | 0 (0.000%) |
| Successful API fixtures · 5 sources | 0 / 1,189 | — | — | 13 (1.093%) | 4 (0.336%) | 0 (0.000%) |

**How to read the table.** Hit rate uses positives. False alert rate uses negatives. Review and incomplete rates use all records and can overlap. Reviews never count as hits. The HTTP fixtures are independently sourced static examples. These panels are reusable development regressions. They do not estimate production prevalence. Sealed evaluation sets remain closed.

- **WCP** — The project's seven-panel replay added 3 detections and lost none. False alerts and reviews were unchanged. All 3,333 reviews were on negatives (0.4386%). Of 2,340 incomplete requests, 45 alerted and 2,295 needed review. Complete requests accounted for 72.74% of input bytes. The 20,000-row subset is included once. Attack and benign traffic have different field-count distributions.
- **CSIC HTTP 2010** — The positive column is the dataset's anomaly label, including business deviations. Interpret 7,887 as alerts on anomalies. Neither a schema violation nor a missing business constraint establishes an attack.
- **Payloads** — In **v0.3.5**, `DetectPayload` on the bundled `wild_holdout` split reaches **1,640 / 1,709 (95.96%)** hits at 128d (**1,560** exact families, **0 / 1,845** false alerts, **0** benign reviews, **0** incomplete, **198 / 200** localized long-document needles), with bit-identical CGO and Pure Go decisions; the table above retains the frozen v0.3.0 (`0dc38e26`) multi-corpus baseline for like-for-like offline comparison. `PredictPayload2x` reports **1,648 / 1,709 (96.43%)** hits (**1,563** exact families), 4 false alerts and 196 needle hits. The separate generated 735-sample holdout reaches **99.32%** (128d, Macro-F1 **0.9937**, Attack Macro-F1 **1.0000**) and **98.50%** (64d) class accuracy with **0 / 285** benign false alerts and **0 / 175** hard-negative false alerts.
- **Difficult contexts** — On 20,600 constructed field-position controls, alerts fell from 2,556 to 2,542 in the v0.3.0 baseline. In v0.3.1–v0.3.5, coherent minified-JS, source-code and fenced technical-article fields preserve their genre suppression across HTTP query, form and cookie percent-encoding when no unfenced hard exploit chain is present, and `HTTPProfile.WithDomainIntelligence()` resolves domain-coherent `RichMarkup` and `CodeQueryDSL` reviews while elevating strict scalar (`IntID`, `UUID`, `Enum`, `Float`) domain violations. [Additional comparisons and limits](https://github.com/yaklang/secvec/releases/tag/v0.3.5) include external and protocol diagnostics.

## Performance

These are **end-to-end detector calls** on a shared Apple M1 Ultra (20 CPU cores, macOS arm64, Go 1.22.12). Each column is the median of five timed passes after a serial reference and warm-up. One worker sets `GOMAXPROCS=1`. Input loading, setup and network time are excluded.

| One worker | Complete input / payload Mbps | Complete QPS | Mean / P95 / P99 µs | Go B/op / allocs/op |
| --- | ---: | ---: | ---: | ---: |
| Payload · CGO | 201.3 / 201.3 | 6,939 | 144.0 / 759.6 / 1693.2 | 0.08 / 0.00197 |
| HTTP · CGO | 271.2 / 220.8 | 50,262 | 19.8 / 60.5 / 233.5 | 96.00 / 1.00003 |
| HTTP shadow · CGO | 295.2 / 240.3 | 54,709 | 18.2 / 59.0 / 231.1 | 0.00 / 0.00003 |
| Payload · Pure Go | 108.1 / 108.1 | 3,726 | 268.2 / 1477.9 / 3038.6 | 0.05 / 0.00141 |
| HTTP · Pure Go | 218.9 / 178.1 | 40,558 | 24.6 / 101.7 / 256.3 | 96.00 / 1.00003 |
| HTTP shadow · Pure Go | 232.2 / 189.0 | 43,023 | 23.2 / 100.3 / 254.8 | 0.00 / 0.00003 |

`PayloadWorker.Detect` processed the 3,554 bundled wild documents. `DetectResultInto` and `HTTPWorker.Inspect` processed 65,536 synthetic HTTP/1.1 wire requests, including repeated query fields, cookies, forms, JSON and multipart uploads. Both fixtures had complete native coverage. Throughput counts complete bytes only. Go allocation figures exclude native memory.

At 16 workers, CGO HTTP reached **2,960 Mbps** and shadow reached **3,404 Mbps**. The two processes used a median of 12.1 and 12.1 CPU cores respectively. Other workloads were active. These are fixture results, and production request sizes, encodings and field counts can change the cost substantially.

[Reproduce the inputs and timings](docs/ADVANCED.md#public-timing-workloads) · [JSON with size buckets, CPU, memory and 1–20 workers](site/assets/data/benchmarks.json) · [Interactive chart](https://yaklang.io/secvec/#benchmarks)

## Upgrading from v0.2.12

Most users can upgrade in place with `go get github.com/yaklang/secvec@v0.3.5` and run their existing tests. Keep the tags used by the application. No model conversion is required for the shipped models. The release pins `github.com/yaklang/minirehs v0.2.5` and resolves `github.com/VillanCh/go-pcre2-lite v0.3.1` without a local workspace or replacement.

| Surface | Upgrade notes |
| --- | --- |
| Existing, default build | Embedding, `Predict*`, `Analyze*`, `Train`, `DecodeModel`, `MarshalBinary` and `DetectPayload` keep their call signatures. `PVec`, `PVec2x` and `PVec4x` keep the 64/128/256 prefix layout. Use 64 or 128 for the payload detector. The 256d wire space is separate. |
| New, default build | `DetectPayloadResult`, `PayloadWorker`, `DetectionResult`, `DetectionPolicy`, `Recommendation` and the `DetectionResult` policy methods. The [telemetry package](telemetry) supports local aggregate measurements. |
| Existing, `minirehs_regions` | `HTTPRegionWorkspace`, `HTTPFilter.FilterInto`, `HTTPFilter.ScreenInto` and `HTTPDetector.DetectInto` remain available. Filtering checks request and value evidence. Screening adds context. Detection resolves eligible reviews. |
| New, `minirehs_regions` | `DetectResultInto`, `ShadowInto`, `HTTPPlan`, `HTTPWorker`, framing options and HTTP telemetry. Unified results check the capture and request line in addition to scan coverage. Stricter framing can expose new gaps, for example an unterminated quoted chunk extension. |
| Offline, `secvec_training` | Additional training and observation APIs. Combine both tags as `-tags minirehs_regions,secvec_training` for HTTP training views. Existing model inference does not need this tag. |
| Experimental, separate files | Payload rank, view and semantic models. With `minirehs_regions`, `HTTPSemanticWorkspace` and `DetectSemanticResultInto` provide an auxiliary ranking. Load a matching payload teacher and HTTP model. None of those weights ship here. |

**Source compatibility caveat.** No removed exported signatures were found under the four tag combinations on either backend. Eight public structs gained fields. Replace positional literals with keyed ones, for example `sv.HTTPScanStats{InputBytes: len(raw)}`. Check serialized snapshots and code that assumes a fixed struct size.

- Default build — `PayloadDetection`, `DetectionResult`, `HTTPScanStats`, `HTTPSourceMap`, `InnerProjection`, `InnerTrack`, `StructureProjection`, `TrackStructure`.
- With `minirehs_regions` — `HTTPFieldTrace`, `HTTPStructureOptions`.

In **v0.3.5**, `payload.svmodel`, `request.svmodel`, `response.svmodel`, `traffic.svmodel`, `wire.svmodel`, and `http_multi.svhf` are retrained while preserving binary format compatibility, the 140-coordinate `SVHREQ01` compiled feature plan, and older model replay across all five spaces at 64, 128 and 256 dimensions. Recheck decisions after upgrading. HTTP parsing, source maps, structural features and coverage can change even with identical weights. Floating-point scores can differ slightly across backends.

## Production integration

Share immutable models and a validated `HTTPPlan`. Bound the input size and waiting queue. Use one `HTTPWorker` per lane and trust domain. Its `Inspect` call is synchronous. A concurrent call returns `ErrHTTPWorkerBusy`. Cancellation cannot interrupt an in-flight scan. Check `Ran`, errors, coverage, advice and the plan version. Join active calls before closing.

With `DetectInto` or `ShadowInto`, consume any borrowed details before another call or `Close`. Keep the input immutable until processing finishes. Store counters and reason codes instead of raw cookies, URLs or body text. Track incomplete scans, overload and review cost alongside alert quality. See [workers and telemetry](docs/ADVANCED.md#bounded-shadow-workers) and [private feedback](docs/ADVANCED.md#learning-from-private-http-feedback).

## Advanced capabilities and training

For a compact representation, use `v := sv.EmbedPayload2x(raw)` and `prediction := model.Predict2x(v)` with the default payload model. `PredictFast2x` skips detailed explanations. `AnalyzeDocument` provides document context. Treat CWE and [MITRE ATT&CK mappings](docs/ADVANCED.md#interpreting-attck-mappings) as investigation hints.

- [Feature index](docs/DIMENSIONS.md) and [vector examples](examples/01_explain_tiers) explain the shared prefixes, syntax and sketch features. [Flow analysis](examples/03_http_and_wire_pipeline) covers request, response and wire metadata.
- [Integration guide](docs/ADVANCED.md) covers profiles, region selection, source mapping, ranking, resource bounds and reproducible offline evaluation. The opt-in semantic value observer retains additional diagnostics. Extra values do not affect model decisions.
- [Local training](examples/02_train_and_eval) and [calibration](docs/ADVANCED.md#reviewed-training-and-calibration) need independent labels, source isolation and a separate final test. Keep model changes off the serving path until reviewed. See the [historical error analysis](docs/TRAINING_FP_FN_ANALYSIS.md) and [data preparation guide](docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md).

## Limitations

Business intent, authentication and the upstream application's actual parser cannot be inferred reliably from bytes alone. Unsupported formats, bounded selection and ambiguous syntax can leave gaps. Measure the cost of reviews and false positives on your application before changing traffic policy. Detection is weak on several external prompt-injection sets, particularly the Portuguese synthetic corpus. Evaluate language and domain coverage separately. Automatic blocking is outside this release's validation scope.

## License

[MIT](LICENSE). Third-party test fixtures retain their respective licenses.
