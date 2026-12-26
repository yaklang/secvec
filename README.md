<p align="center">
  <img src="site/assets/img/hero-banner.svg" alt="SecVec — Context-Aware Security Detection &amp; HTTP Traffic Intelligence" width="940">
</p>

# SecVec

[![CI](https://github.com/yaklang/secvec/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/secvec/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/yaklang/secvec.svg)](https://pkg.go.dev/github.com/yaklang/secvec@v0.4.2)
[![Release](https://img.shields.io/github/v/release/yaklang/secvec?color=b23927)](https://github.com/yaklang/secvec/releases/tag/v0.4.2)
[![License: AGPL-3.0 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-177669.svg)](LICENSE)

**Context-Aware Security Detection & HTTP Traffic Intelligence**

具备业务上下文理解能力的轻量级安全检测与 HTTP 流量分析引擎。

SecVec is a Go library for examining **arbitrary bytes** or **one HTTP request**. It runs locally on the CPU and ships with its own classifiers. A gateway, WAF, NDR sensor or proxy can use the result to triage alerts, inspect an API parameter or locate evidence in a long document.

**[v0.4.2](https://github.com/yaklang/secvec/releases/tag/v0.4.2)** shares compiled Cookie, Set-Cookie, query, form and header plans with Minirehs. Structured HTTP detection uses sparse field selection by default. The embedded models have changed. Replay representative traffic in shadow mode and compare alerts, reviews and incomplete results before rollout.

**[v0.4.0](https://github.com/yaklang/secvec/releases/tag/v0.4.0)** adds a streaming [morpheme analyzer](morpheme) for selected fields and payloads. It uses local syntax and field boundaries to interpret SQL predicates, command arguments and browser expressions. The analyzer has its own budget and semantic vectors. The 64, 128 and 256 dimensional feature layouts are unchanged. Extra analysis takes CPU time. Check the release measurements and replay your traffic in shadow mode before rollout.

**v0.3.9** recognizes complete numeric SQL predicates across literal values and localizes scalar subqueries and complete script elements. It distinguishes display text from executable contexts and preserves field boundaries and decoding evidence. The models, thresholds and field budgets are unchanged. `HTTPDetector.ShadowResultInto` returns scored shadow advice and a detached result in a single scan.

**v0.3.8** transitions SecVec (source code, offline training tools, and embedded model weights) to a dual-license model under [GNU AGPL v3.0](LICENSE) and a [Commercial License](COMMERCIAL.md) from `yaklang.io`. Detection behavior, APIs, and embedded models are unchanged from v0.3.7.

**v0.3.7** checks encoded path segments and parameter values, including nested URL, Base64, JavaScript and HTML encodings. It uses field roles and nearby syntax to distinguish active operations from ordinary business text. The HTTP detector also preserves nested text in Protobuf messages and distinguishes verified numeric padding from unexplained control bytes. The embedded models, field limits and selection policy are unchanged.

**v0.3.6** uses [minirehs v0.2.7](https://github.com/yaklang/minirehs/releases/tag/v0.2.7) to reduce the cost of decoding Cookie values and scanning requests with many fields. It keeps the v0.3.5 model files, field budgets and ranking limits. A worker can share scanning work for repeated values within a request while preserving each field’s position and evidence.

**v0.3.5** added checks for UTF-16 narrowing casts (Ghost Bits), ambiguous HTTP framing, proxy trust headers, and structured XML, GraphQL, Protobuf and multipart inputs. `SerializedContentFlags` identifies serialized formats independently of threat alerts. `SentinelSwept()` reports bounded checks of omitted data. `HTTPRegionReport.VerifiedBusinessRead()` checks scan coverage and field selection together. The release also adds business context and request-response analysis with `AnalyzeExchangeInto`. Start with mirrored traffic. The caller owns enforcement. Optional semantic ranking needs separate models.

[Website / 中文](https://secvec.yaklang.com/) · [Examples / 中文](examples/README.md) · [Upgrade](#upgrading-from-v0212) · [Benchmarks](#detection-quality) · [Integration guide](docs/ADVANCED.md) · [Release notes](https://github.com/yaklang/secvec/releases/tag/v0.4.2)

**For maintainers · 算法维护**　SecVec 基础攻击检测进入长尾维护阶段。遇到大面积漏报、误报或覆盖下降时，优先解决共同根因。参见[长尾排查与主要矛盾处理方法](CONTRIBUTING.md)。

## Quick start

Use Go **1.22.12** or later. In an existing module, run just the last command.

```sh
mkdir secvec-demo && cd secvec-demo
go mod init example.org/secvec-demo
go get github.com/yaklang/secvec@v0.4.2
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

For optional family diagnostics, call `Model.DetectPayloadResultWithCandidates`, `HTTPDetector.DetectResultWithCandidatesInto` or `HTTPDetector.ShadowResultWithCandidatesInto`. The [candidate result](family_candidates.go) keeps the same primary decision and separates model rankings, field signals and independent witnesses. Scores are uncalibrated and comparable only within their source model. A runner-up alone cannot establish a second attack. Ordinary calls omit these diagnostics.

Call `advice, err := result.Recommend(sv.DetectionPolicy{})`. The zero policy preserves native alerts on complete, resolved inputs, recommends review on incomplete or unresolved inputs and disables block advice. A [Recommendation](detection_result.go) contains `Alert`, `Review` and `Block`.

A custom `DetectionPolicy` must match the score source. Choose a positive `AlertAt` and optional `ReviewAt` and `BlockAt` using separate, representative calibration data. Cuts include ties and can change advice in either direction. Invalid policies or missing scores for an explicit policy return review and an error. `ShouldAlert`, `ShouldReview` and `ShouldBlock` discard that error. Use `Recommend` at the integration boundary. No method sends a response or drops traffic.

## Shadow deployment

Mirror one request to `HTTPDetector.ShadowInto`. It calls `DetectInto` once, then returns borrowed detection details and a detached [HTTPShadowDecision](http_shadow.go). Track `Action`, `Status`, `Issues` and `Reasons` alongside native alerts and errors. The shadow policy is experimental and separate from `DetectionPolicy`.

When you also need field evidence for a retained event, call `HTTPDetector.ShadowResultInto` once. Supply the actual capture state from your adapter. The method includes scores. Only the first return value, `HTTPDetection`, borrows input and workspace storage. Copy any required vectors before reusing the workspace.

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

Selected fields can also enter bounded local parsers. These use the raw spelling and eligible decoded views of that field. A transport boundary ends the previous field’s expression. Check `Coverage`, `Review` and `Uncertainty` for incomplete analysis.

The payload detector combines local evidence with document features such as code, prose, configuration text and fenced examples. A frozen HTTP profile can separately flag business constraints. Review recurring errors by application, role and encoding before adapting a local model.

`DefaultHTTPScreenConfig` permits up to 8,192 candidate fields, 128 KiB aggregate field payload and a 128 KiB decoding limit. The selection policy uses `MinK=2`, `MaxK=32` and `ExpandAt=0.05`, subject to available fields. `DefaultHTTPMultiConfig` starts with 1,024 fields. These caps do not replace a service-level request size limit. Changing N, K or byte budgets changes the population the model sees.

## Detection quality

The [v0.4.2 evaluation](https://github.com/yaklang/secvec/releases/tag/v0.4.2) reports raw and reviewed labels separately. In the mixed WCP subset, the detector alerted on 9,986 of 10,000 positives and 1 of 10,000 negatives. On Wild it alerted on 1,667 of 1,709 positives and none of 1,845 negatives. These counts describe the named panels.

The following v0.3.9 results use the same embedded models as v0.3.8. HTTP quality replays use `ShadowInto` with complete input, `DefaultHTTPScreenConfig` and no profile. The trusted records row uses `ReconstructedHTTPConfig` on the same requests. The WCP throughput test calls `DetectInto`. We replayed 42 development panels in 55 configurations. All six configurations with both CGO and Pure Go results matched record for record.

| Input and API | Positive / negative | Hits (rate) | Misses | False alerts (rate) | Review | Incomplete |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Wild · `DetectPayload` 128d | 1,709 / 1,845 | 1,667 (97.54%) | 42 | 0 (0.000%) | 0 (0.000%) | 0 (0.000%) |
| Wild · `DetectPayload` 64d | 1,709 / 1,845 | 1,652 (96.66%) | 57 | 0 (0.000%) | 1 (0.028%) | 0 (0.000%) |
| Hard benign payloads · 128d | 0 / 1,200 | — | — | 0 (0.000%) | 0 (0.000%) | 0 (0.000%) |
| WCP · all seven panels (default) | 39,738 / 760,000 | 39,673 (99.84%) | 65 | 143 (0.019%) | 3,143 (0.393%) | 2,340 (0.293%) |
| WCP · trusted records | 39,738 / 760,000 | 39,673 (99.84%) | 65 | 128 (0.017%) | 1,370 (0.171%) | 433 (0.054%) |
| WCP · included subset | 10,000 / 10,000 | 9,983 (99.83%) | 17 | 1 (0.010%) | 44 (0.220%) | 34 (0.170%) |
| Classical twins · HTTP | 458 / 846 | 458 (100.0%) | 0 | 0 (0.000%) | 0 (0.000%) | 0 (0.000%) |
| CSIC · anomaly labels | 25,065 / 36,000 | 8,118 (32.39%) | 16,947 | 0 (0.000%) | 0 (0.000%) | 0 (0.000%) |
| Business HTTP · development | 0 / 6,537 | — | — | 14 (0.214%) | 3 (0.046%) | 0 (0.000%) |
| Successful API fixtures · 12 sources | 0 / 3,523 | — | — | 8 (0.227%) | 12 (0.341%) | 0 (0.000%) |
| Successful API fixtures · 5 sources | 0 / 1,189 | — | — | 10 (0.841%) | 4 (0.336%) | 0 (0.000%) |

**How to read the table.** Hit rate uses positives. False alert rate uses negatives. Review and incomplete rates use all records and can overlap. Reviews never count as hits. The HTTP fixtures are independently sourced static examples. These panels are reusable development regressions. They do not estimate production prevalence. Sealed evaluation sets remain closed.

- **WCP** — Relative to v0.3.8, each mode detected eight more positives and retained every previous hit. False alerts fell from 147 to 143 on the default path and from 132 to 128 on trusted records. Neither mode issued `WOULD_BLOCK` on a negative label. The table counts native reviews. The shadow policy separately requested review for 3,194 negative records by default and 1,386 with trusted reconstruction, unchanged in both modes.
- **Label scope** — A separate HTTP regression panel retained 24 alerts on 498 negative labels. Four of these alerts match command execution in [upstream CRS fixtures](https://github.com/coreruleset/coreruleset/blob/5623d6e4c13e0bbe5a3d72f046518fcab3d2d46d/tests/regression/tests/REQUEST-932-APPLICATION-ATTACK-RCE/932230.yaml). Those fixtures exclude one specific rule. We retained the original labels and counted all four as false alerts in that panel.
- **CSIC HTTP 2010** — The positive column is the dataset's anomaly label, including business deviations. Interpret 8,118 as alerts on anomalies (`0 / 36,000` normal alerts). Neither a schema violation nor a missing business constraint establishes an attack.
- **Payloads** — On the bundled `wild_holdout` development regression, v0.3.5 `DetectPayload` at 128d detected **1,667 / 1,709 (97.54%)** attacks, matched **1,578** families exactly and raised **0 / 1,845** benign alerts (`0` reviews, `0` incomplete). Evidence overlapped **200 / 200** long-document needles. At 64d, `DetectPayload` detected **1,652 / 1,709 (96.66%)** attacks with **0 / 1,845** false alerts and **199 / 200** needles.
- **Syntax twins, GhostBits & enterprise protocols** — In v0.3.5, AST-scoped verification for declarative templates (Jinja2/Twig/Mustache/Handlebars/Liquid/Pongo2/Mako/Pug/Go), parameterized ORM SQL, and XML `<bean>` nodes achieves **458 / 458 (100%)** HTTP twin hits (`0 / 846` false alerts) and **599 / 599 (100%)** payload twin hits (`0 / 1,404` false alerts). GhostBits UTF-16 narrowing variants detect **94 / 94** HTTP and payload cases (`0 / 58` false alerts), HTTP smuggling and proxy trust-header differentials detect **786 / 831** (`0 / 4,378` false alerts), and enterprise XML/GraphQL/Protobuf/multipart suites detect **866 / 879** (`2 / 5,264` false alerts). [Additional comparisons and limits](https://github.com/yaklang/secvec/releases/tag/v0.3.5) include multi-field evidence competition diagnostics.

## Performance

See the [v0.4.2 release measurements](https://github.com/yaklang/secvec/releases/tag/v0.4.2) for the current detector. The historical results below use earlier detection paths.

The [v0.3.7 release notes](https://github.com/yaklang/secvec/releases/tag/v0.3.7) include the single-worker HTTP measurements on the 20,000-request WCP timing panel. Complete throughput counts only bytes from fully inspected requests and includes time spent on all requests. The seven-panel quality replay above includes that panel.

The table below reports **v0.3.5 end-to-end detector calls** on an Apple M1 Ultra (20 CPU cores, macOS arm64, Go 1.22.12). Each column is the median of five timed passes after a serial reference and warm-up. One worker sets `GOMAXPROCS=1`. Input loading, setup and network time are excluded.

| One worker | Complete input / payload Mbps | Complete QPS | Mean / P95 / P99 µs | Go B/op / allocs/op |
| --- | ---: | ---: | ---: | ---: |
| Payload · CGO | 209.4 / 209.4 | 7,219 | 138.4 / 710.4 / 1608.7 | 0.27 / 0.00450 |
| HTTP · CGO | 320.7 / 261.0 | 59,423 | 16.7 / 44.5 / 222.9 | 0.00 / 0.00003 |
| HTTP shadow · CGO | 324.9 / 264.5 | 60,211 | 16.5 / 44.3 / 222.8 | 0.00 / 0.00003 |
| Payload · Pure Go | 126.1 / 126.1 | 4,348 | 229.9 / 1251.9 / 2471.3 | 0.22 / 0.00394 |
| HTTP · Pure Go | 293.6 / 239.0 | 54,402 | 18.3 / 72.4 / 192.4 | 0.00 / 0.00003 |
| HTTP shadow · Pure Go | 297.5 / 242.2 | 55,129 | 18.1 / 72.6 / 192.4 | 0.00 / 0.00003 |

`PayloadWorker.Detect` processed the 3,554 bundled wild documents. `DetectResultInto` and `HTTPWorker.Inspect` processed 65,536 synthetic HTTP/1.1 wire requests, including repeated query fields, cookies, forms, JSON and multipart uploads. Both fixtures had complete native coverage and zero steady-state Go heap bytes per HTTP request. Throughput counts complete bytes only. Go allocation figures exclude native memory.

In v0.3.5, at 16 workers, CGO HTTP reached **4,602 Mbps** (`852,856 QPS`) and shadow reached **4,775 Mbps** (`15.8–15.9` active CPU cores); Pure Go HTTP reached **4,314 Mbps**. On complex multi-field WCP traffic (which exercises deep decoding, AST verification and multi-field competition), single-worker CGO HTTP measured **193.7 Mbps** raw (**160.7 Mbps** complete, P99 **669.5 µs**). Production request sizes, encodings and field counts can change the cost substantially.

[Reproduce the inputs and timings](docs/ADVANCED.md#public-timing-workloads) · [JSON with size buckets, CPU, memory and 1–20 workers](site/assets/data/benchmarks.json) · [Interactive chart](https://secvec.yaklang.com/#benchmarks)

## Upgrading from v0.2.12

Most users can upgrade in place with `go get github.com/yaklang/secvec@v0.4.2` and run their existing tests. Keep the tags used by the application. No model conversion is required for the shipped models. The release pins `github.com/yaklang/minirehs v0.2.9` and resolves `github.com/VillanCh/go-pcre2-lite v0.3.1` without a local workspace or replacement.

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

In **v0.3.5**, `request.svmodel`, `response.svmodel`, `traffic.svmodel` and `wire.svmodel` have updated weights. `payload.svmodel` and `http_multi.svhf` retain their v0.3.1 weights. The binary formats and 140-coordinate `SVHREQ01` compiled feature plan are unchanged. Recheck decisions after upgrading. HTTP parsing, source maps, structural features and coverage can change even with identical weights. Floating-point scores can differ slightly across backends.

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

Dual-licensed under [GNU AGPL v3.0 (`AGPL-3.0-only`)](LICENSE) and a [Commercial License](COMMERCIAL.md) from `yaklang.io` (covering source code, offline training tools, and embedded model weights). Proprietary, closed-source, OEM, or hosted/SaaS deployments that do not disclose full source code under AGPL-3.0 require a separate commercial license—see [COMMERCIAL.md](COMMERCIAL.md). Third-party test fixtures retain their respective licenses.
